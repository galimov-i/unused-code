#!/usr/bin/env python3
"""
Детектор Неиспользуемого Кода для Python проектов

Обнаруживает:
- Неиспользуемые импорты
- Неиспользуемые переменные
- Мертвые функции и классы
- Неиспользуемые параметры функций

Использует двухпроходный AST анализ для точного определения неиспользуемого кода.
"""

import argparse
import ast
import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# ============================================================================
# КОНСТАНТЫ И КОНФИГУРАЦИЯ
# ============================================================================

# Директории, которые исключаются из сканирования
EXCLUDED_DIRS: Set[str] = {
    ".git", "__pycache__", "venv", "env", ".pytest_cache",
    "site-packages", ".idea", ".vscode"
}

# Файлы, которые исключаются из сканирования
EXCLUDED_FILES: Set[str] = {"conftest.py", "__main__.py"}

# Паттерны файлов для исключения
EXCLUDED_PATTERNS: Set[str] = {"test_*.py", "*_test.py"}

# Dunder методы, которые вызываются средой выполнения Python (никогда не помечаются как неиспользуемые)
DUNDER_METHODS: Set[str] = {
    "__init__", "__str__", "__repr__", "__eq__", "__ne__", "__lt__", "__le__",
    "__gt__", "__ge__", "__hash__", "__bool__", "__len__", "__getitem__",
    "__setitem__", "__delitem__", "__contains__", "__iter__", "__next__",
    "__enter__", "__exit__", "__call__", "__getattr__", "__setattr__",
    "__delattr__", "__getattribute__", "__new__", "__del__", "__format__",
    "__reduce__", "__reduce_ex__", "__subclasshook__", "__dir__", "__sizeof__",
    "__instancecheck__", "__subclasscheck__", "__set_name__", "__prepare__",
    "__init_subclass__", "__class_getitem__"
}

# Декораторы фреймворков (функции с такими декораторами не помечаются как неиспользуемые)
FRAMEWORK_DECORATORS: Set[str] = {
    "app.route", "route", "cached_function", "cache", "lru_cache",
    "property", "staticmethod", "classmethod", "abstractmethod", "dataclass",
    "click.command", "click.group", "pytest.fixture", "celery.task", "task"
}

# Динамические вызовы, которые делают анализ неопределенным
DYNAMIC_CALLS: Set[str] = {
    "getattr", "setattr", "hasattr", "globals", "locals",
    "exec", "eval", "__import__", "importlib.import_module"
}

# ============================================================================
# СТРУКТУРЫ ДАННЫХ
# ============================================================================


@dataclass
class UnusedCodeResult:
    """Результат анализа - одно обнаружение неиспользуемого кода."""
    file_path: str      # Путь к файлу
    line_no: int        # Номер строки
    name: str          # Имя неиспользуемой сущности
    category: str      # Категория: 'import', 'variable', 'function', 'class', 'parameter'
    severity: str      # Уровень серьезности: 'ERROR', 'WARNING', 'INFO'
    message: str       # Сообщение об ошибке
    context: Optional[str] = None  # Дополнительный контекст или причина неопределенности


@dataclass
class AnalysisConfig:
    """Конфигурация для анализа кода."""
    project_root: Path
    exclude_dirs: Set[str] = None
    exclude_files: Set[str] = None
    exclude_patterns: Set[str] = None
    db_path: Path = None

    def __post_init__(self):
        """Инициализация значений по умолчанию."""
        if self.exclude_dirs is None:
            self.exclude_dirs = EXCLUDED_DIRS.copy()
        if self.exclude_files is None:
            self.exclude_files = EXCLUDED_FILES.copy()
        if self.exclude_patterns is None:
            self.exclude_patterns = EXCLUDED_PATTERNS.copy()
        if self.db_path is None:
            self.db_path = self.project_root / ".unused_code.db"


# ============================================================================
# AST ПОСЕТИТЕЛИ (VISITORS) ДЛЯ СБОРА ДАННЫХ
# ============================================================================


class ImportCollector(ast.NodeVisitor):
    """Собирает все операторы импорта из AST."""

    def __init__(self):
        self.imports: Dict[str, Tuple[int, str]] = {}  # name -> (line_no, module)
        self.star_imports: Set[str] = set()  # модули с "import *"
        self.type_checking_imports: Set[str] = set()  # импорты в TYPE_CHECKING блоке
        self.in_type_checking = False

    def visit_Import(self, node: ast.Import):
        """Обработка оператора import."""
        if self.in_type_checking:
            # Импорты в TYPE_CHECKING блоке не используются в runtime
            for alias in node.names:
                self.type_checking_imports.add(alias.name)
        else:
            for alias in node.names:
                name = alias.asname if alias.asname else alias.name
                self.imports[name] = (node.lineno, alias.name)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        """Обработка оператора from ... import."""
        if node.module is None:
            return

        if self.in_type_checking:
            for alias in node.names:
                name = alias.asname if alias.asname else alias.name
                self.type_checking_imports.add(name)
        else:
            # Проверка на star import
            if node.names and any(alias.name == "*" for alias in node.names):
                self.star_imports.add(node.module or "")
            else:
                for alias in node.names:
                    name = alias.asname if alias.asname else alias.name
                    self.imports[name] = (node.lineno, node.module or "")

    def visit_If(self, node: ast.If):
        """Проверка блока TYPE_CHECKING."""
        if isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            old_state = self.in_type_checking
            self.in_type_checking = True
            for stmt in node.body:
                self.visit(stmt)
            self.in_type_checking = old_state
        else:
            self.generic_visit(node)


class DefinitionCollector(ast.NodeVisitor):
    """Собирает все определения (функции, классы, переменные) из AST."""

    def __init__(self):
        self.definitions: Dict[str, Tuple[str, int, str]] = {}  # name -> (type, line_no, scope)
        self.scope_stack: List[str] = []  # стек текущих областей видимости
        self.decorators: Dict[str, List[str]] = {}  # name -> список декораторов

    def _current_scope(self) -> str:
        """Получить текущий путь области видимости (например, 'ClassName.MethodName')."""
        return ".".join(self.scope_stack) if self.scope_stack else ""

    def _add_definition(self, name: str, def_type: str, line_no: int):
        """Добавить определение в словарь."""
        scope = self._current_scope()
        full_name = f"{scope}.{name}" if scope else name
        self.definitions[full_name] = (def_type, line_no, scope)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Обработка определения функции."""
        # Сбор декораторов
        decorator_names = [self._get_decorator_name(d) for d in node.decorator_list]
        decorator_names = [d for d in decorator_names if d]
        self.decorators[node.name] = decorator_names

        # Добавление определения функции
        self._add_definition(node.name, "function", node.lineno)

        # Отслеживание параметров функции
        func_scope = f"{self._current_scope()}.{node.name}" if self._current_scope() else node.name
        for arg in node.args.args:
            if arg.arg not in ("self", "cls"):  # self и cls всегда используются
                param_key = f"{func_scope}.{arg.arg}"
                self.definitions[param_key] = ("parameter", arg.lineno, func_scope)

        # Вход в область видимости функции
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        """Обработка определения async функции (аналогично обычной функции)."""
        decorator_names = [self._get_decorator_name(d) for d in node.decorator_list]
        decorator_names = [d for d in decorator_names if d]
        self.decorators[node.name] = decorator_names
        self._add_definition(node.name, "function", node.lineno)

        func_scope = f"{self._current_scope()}.{node.name}" if self._current_scope() else node.name
        for arg in node.args.args:
            if arg.arg not in ("self", "cls"):
                param_key = f"{func_scope}.{arg.arg}"
                self.definitions[param_key] = ("parameter", arg.lineno, func_scope)

        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_ClassDef(self, node: ast.ClassDef):
        """Обработка определения класса."""
        self._add_definition(node.name, "class", node.lineno)
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_Assign(self, node: ast.Assign):
        """Обработка оператора присваивания."""
        for target in node.targets:
            self._visit_target(target, node.lineno)

    def _visit_target(self, target, lineno):
        """Рекурсивная обработка целей присваивания."""
        if isinstance(target, ast.Name):
            # Отслеживаем переменные в любой области видимости
            self._add_definition(target.id, "variable", lineno)
        elif isinstance(target, (ast.Tuple, ast.List)):
            # Обработка распаковки кортежей/списков
            for elt in target.elts:
                self._visit_target(elt, lineno)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        """Обработка аннотированного присваивания."""
        if isinstance(node.target, ast.Name):
            if not self.scope_stack or len(self.scope_stack) == 1:
                self._add_definition(node.target.id, "variable", node.lineno)

    def _get_decorator_name(self, decorator: ast.expr) -> str:
        """Извлечь имя декоратора из AST узла."""
        if isinstance(decorator, ast.Name):
            return decorator.id
        elif isinstance(decorator, ast.Attribute):
            # Обработка @app.route, @module.function и т.д.
            parts = []
            node = decorator
            while isinstance(node, ast.Attribute):
                parts.append(node.attr)
                node = node.value
            if isinstance(node, ast.Name):
                parts.append(node.id)
            return ".".join(reversed(parts))
        elif isinstance(decorator, ast.Call):
            # Обработка @decorator(), @app.route() и т.д.
            if isinstance(decorator.func, ast.Name):
                return decorator.func.id
            elif isinstance(decorator.func, ast.Attribute):
                parts = []
                node = decorator.func
                while isinstance(node, ast.Attribute):
                    parts.append(node.attr)
                    node = node.value
                if isinstance(node, ast.Name):
                    parts.append(node.id)
                return ".".join(reversed(parts))
        return ""


class ReferenceCollector(ast.NodeVisitor):
    """Собирает все использования (ссылки) имен из AST."""

    def __init__(self):
        self.references: Dict[str, List[int]] = {}  # name -> список номеров строк
        self.scoped_references: Dict[str, Set[str]] = {}  # scope -> множество имен
        self.scope_stack: List[str] = []
        self.has_dynamic_calls = False
        self.has_string_interpolation = False
        self.has_main_block = False
        self.main_block_names: Set[str] = set()

    def _add_reference(self, name: str, line_no: int):
        """Добавить ссылку на имя."""
        if name not in self.references:
            self.references[name] = []
        self.references[name].append(line_no)

    def visit_Name(self, node: ast.Name):
        """Обработка узла имени (переменная/функция)."""
        # Отслеживаем только Load контекст (использование), не Store (присваивание)
        if isinstance(node.ctx, ast.Load):
            self._add_reference(node.id, node.lineno)
            
            # Добавляем scoped reference
            scope = ".".join(self.scope_stack) if self.scope_stack else ""
            if scope not in self.scoped_references:
                self.scoped_references[scope] = set()
            self.scoped_references[scope].add(node.id)

    def visit_Attribute(self, node: ast.Attribute):
        """Обработка доступа к атрибуту (например, obj.method)."""
        if isinstance(node.ctx, ast.Load):
            self._add_reference(node.attr, node.lineno)
        self.visit(node.value)

    def visit_Call(self, node: ast.Call):
        """Обработка вызова функции."""
        # Проверка на динамические вызовы
        if isinstance(node.func, ast.Name):
            if node.func.id in DYNAMIC_CALLS:
                self.has_dynamic_calls = True
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in DYNAMIC_CALLS:
                self.has_dynamic_calls = True
            # Обработка getattr(obj, 'name') паттерна
            if node.func.attr == "getattr" and len(node.args) >= 2:
                if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    self._add_reference(node.args[1].value, node.lineno)

        self.generic_visit(node)

    def visit_JoinedStr(self, node: ast.JoinedStr):
        """Обработка f-строки (интерполяция строк)."""
        self.has_string_interpolation = True
        self.generic_visit(node)

    def visit_If(self, node: ast.If):
        """Проверка блока __name__ == "__main__"."""
        if (isinstance(node.test, ast.Compare) and
            isinstance(node.test.left, ast.Name) and
            node.test.left.id == "__name__" and
            len(node.test.comparators) == 1 and
            isinstance(node.test.comparators[0], ast.Constant) and
            node.test.comparators[0].value == "__main__"):
            
            self.has_main_block = True
            # Сбор имен, используемых в main блоке
            for stmt in node.body:
                collector = ReferenceCollector()
                collector.scope_stack = self.scope_stack.copy()
                collector.visit(stmt)
                self.main_block_names.update(collector.references.keys())

        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        """Отслеживание области видимости функции."""
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        """Отслеживание области видимости async функции."""
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()

    def visit_ClassDef(self, node: ast.ClassDef):
        """Отслеживание области видимости класса."""
        self.scope_stack.append(node.name)
        self.generic_visit(node)
        self.scope_stack.pop()


# ============================================================================
# БАЗА ДАННЫХ ДЛЯ ХРАНЕНИЯ РЕЗУЛЬТАТОВ
# ============================================================================


class Database:
    """Управление SQLite базой данных для хранения результатов анализа."""

    def __init__(self, db_path: Path):
        """Инициализация подключения к базе данных."""
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self._create_tables()

    def _create_tables(self):
        """Создание таблиц базы данных, если они не существуют."""
        cursor = self.conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analysis_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                project_root TEXT NOT NULL,
                files_scanned INTEGER,
                findings_count INTEGER
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER,
                file_path TEXT NOT NULL,
                line_no INTEGER NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                context TEXT,
                FOREIGN KEY (run_id) REFERENCES analysis_runs(id)
            )
        """)
        # Создание индексов для быстрого поиска
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_file ON findings(file_path)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)")
        self.conn.commit()

    def save_run(self, project_root: str, files_scanned: int, findings: List[UnusedCodeResult]) -> int:
        """Сохранить новый запуск анализа и его результаты."""
        cursor = self.conn.cursor()
        timestamp = datetime.now().isoformat()

        # Вставка записи о запуске
        cursor.execute("""
            INSERT INTO analysis_runs (timestamp, project_root, files_scanned, findings_count)
            VALUES (?, ?, ?, ?)
        """, (timestamp, project_root, files_scanned, len(findings)))

        run_id = cursor.lastrowid

        # Вставка находок
        for finding in findings:
            cursor.execute("""
                INSERT INTO findings (run_id, file_path, line_no, name, category, severity, message, context)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (run_id, finding.file_path, finding.line_no, finding.name,
                  finding.category, finding.severity, finding.message, finding.context))

        self.conn.commit()
        return run_id

    def close(self):
        """Закрыть подключение к базе данных."""
        self.conn.close()


# ============================================================================
# ОСНОВНОЙ АНАЛИЗАТОР
# ============================================================================


class CodeAnalyzer:
    """Основной класс анализатора для обнаружения неиспользуемого кода."""

    def __init__(self, config: AnalysisConfig):
        """Инициализация анализатора с конфигурацией."""
        self.config = config
        # Структуры данных для хранения собранной информации
        self.all_imports: Dict[str, Dict[str, Tuple[int, str]]] = {}  # file -> {name -> (line, module)}
        self.all_definitions: Dict[str, Dict[str, Tuple[str, int, str]]] = {}  # file -> {name -> (type, line, scope)}
        self.all_references: Dict[str, Dict[str, List[int]]] = {}  # file -> {name -> [lines]}
        self.all_scoped_references: Dict[str, Dict[str, Set[str]]] = {}  # file -> {scope -> {names}}
        self.all_decorators: Dict[str, Dict[str, List[str]]] = {}  # file -> {name -> [decorators]}
        self.file_metadata: Dict[str, dict] = {}  # file -> metadata

    def analyze_project(self) -> List[UnusedCodeResult]:
        """Проанализировать весь проект и вернуть результаты."""
        logging.info(f"Начало анализа проекта: {self.config.project_root}")

        # Шаг 1: Обнаружение и парсинг всех Python файлов
        python_files = self._discover_python_files()
        logging.info(f"Найдено {len(python_files)} Python файлов для анализа")

        # Шаг 2: Проход 1 - Фаза сбора данных
        for file_path in python_files:
            try:
                self._collect_file_data(file_path)
            except Exception as e:
                logging.warning(f"Ошибка при анализе {file_path}: {e}")

        # Шаг 3: Проход 2 - Фаза анализа
        findings = self._analyze_findings()

        logging.info(f"Анализ завершен. Найдено {len(findings)} проблем")
        return findings

    def _discover_python_files(self) -> List[Path]:
        """Обнаружить все Python файлы в проекте."""
        python_files = []
        project_root = Path(self.config.project_root)

        for py_file in project_root.rglob("*.py"):
            # Проверка на исключенные директории
            if any(excluded_dir in py_file.parts for excluded_dir in self.config.exclude_dirs):
                continue

            # Проверка на исключенные файлы и паттерны
            file_name = py_file.name
            if file_name in self.config.exclude_files:
                continue

            if any(self._matches_pattern(file_name, pattern) for pattern in self.config.exclude_patterns):
                continue

            # Специальная обработка: пропуск __init__.py
            if file_name == "__init__.py":
                continue

            python_files.append(py_file)

        return sorted(python_files)

    def _matches_pattern(self, filename: str, pattern: str) -> bool:
        """Проверить, соответствует ли имя файла паттерну (простое glob-подобное сопоставление)."""
        if pattern.startswith("*") and pattern.endswith("*"):
            return pattern[1:-1] in filename
        elif pattern.startswith("*"):
            return filename.endswith(pattern[1:])
        elif pattern.endswith("*"):
            return filename.startswith(pattern[:-1])
        return filename == pattern

    def _collect_file_data(self, file_path: Path):
        """Собрать импорты, определения и ссылки из файла."""
        try:
            # Попытка чтения с UTF-8, fallback на latin-1 при ошибках кодировки
            try:
                source = file_path.read_text(encoding="utf-8-sig")
            except UnicodeDecodeError:
                try:
                    source = file_path.read_text(encoding="latin-1")
                    logging.warning(f"Использована кодировка latin-1 для {file_path}")
                except Exception as e:
                    logging.error(f"Не удалось прочитать {file_path}: {e}")
                    return

            # Парсинг AST
            try:
                tree = ast.parse(source, filename=str(file_path))
            except SyntaxError as e:
                logging.warning(f"Синтаксическая ошибка в {file_path}:{e.lineno}: {e.msg}")
                return

            file_str = str(file_path)

            # Сбор импортов
            import_collector = ImportCollector()
            import_collector.visit(tree)
            self.all_imports[file_str] = import_collector.imports
            self.file_metadata[file_str] = {
                "star_imports": import_collector.star_imports,
                "type_checking_imports": import_collector.type_checking_imports,
            }

            # Сбор определений
            def_collector = DefinitionCollector()
            def_collector.visit(tree)
            self.all_definitions[file_str] = def_collector.definitions
            self.all_decorators[file_str] = def_collector.decorators

            # Сбор ссылок
            ref_collector = ReferenceCollector()
            ref_collector.visit(tree)
            self.all_references[file_str] = ref_collector.references
            self.all_scoped_references[file_str] = ref_collector.scoped_references
            self.file_metadata[file_str].update({
                "has_dynamic_calls": ref_collector.has_dynamic_calls,
                "has_string_interpolation": ref_collector.has_string_interpolation,
                "has_main_block": ref_collector.has_main_block,
                "main_block_names": ref_collector.main_block_names,
            })

        except Exception as e:
            logging.error(f"Неожиданная ошибка при обработке {file_path}: {e}")

    def _analyze_findings(self) -> List[UnusedCodeResult]:
        """Проанализировать собранные данные для поиска неиспользуемого кода."""
        findings = []

        # Построение глобальной карты ссылок (по всем файлам)
        global_references: Dict[str, Set[str]] = {}  # name -> множество файлов, которые ссылаются на него
        for file_path, refs in self.all_references.items():
            for name in refs.keys():
                if name not in global_references:
                    global_references[name] = set()
                global_references[name].add(file_path)

        # Проверка каждого файла
        for file_path in self.all_imports.keys():
            file_findings = self._analyze_file(file_path, global_references)
            findings.extend(file_findings)

        return findings

    def _analyze_file(self, file_path: str, global_references: Dict[str, Set[str]]) -> List[UnusedCodeResult]:
        """Проанализировать один файл на предмет неиспользуемого кода."""
        findings = []
        metadata = self.file_metadata.get(file_path, {})
        imports = self.all_imports.get(file_path, {})
        definitions = self.all_definitions.get(file_path, {})
        references = self.all_references.get(file_path, {})
        scoped_references = self.all_scoped_references.get(file_path, {})
        decorators = self.all_decorators.get(file_path, {})

        # Проверка на __all__ экспорт список
        has_all_export, all_exports = self._check_all_export(file_path)

        # 1. Проверка неиспользуемых импортов
        findings.extend(self._check_unused_imports(
            file_path, imports, references, global_references, metadata, has_all_export, all_exports
        ))

        # 2. Проверка неиспользуемых переменных
        findings.extend(self._check_unused_variables(
            file_path, definitions, metadata, scoped_references
        ))

        # 3. Проверка неиспользуемых функций и классов
        findings.extend(self._check_unused_functions_classes(
            file_path, definitions, references, global_references, decorators, metadata
        ))

        # 4. Проверка неиспользуемых параметров
        findings.extend(self._check_unused_parameters(file_path, definitions, scoped_references))

        return findings

    def _check_all_export(self, file_path: str) -> Tuple[bool, Set[str]]:
        """Проверить наличие и содержимое __all__ экспорта."""
        has_all_export = False
        all_exports: Set[str] = set()
        try:
            source_file = Path(file_path)
            if source_file.exists():
                source = source_file.read_text(encoding="utf-8-sig")
                tree = ast.parse(source, filename=file_path)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            if isinstance(target, ast.Name) and target.id == "__all__":
                                has_all_export = True
                                if isinstance(node.value, (ast.List, ast.Tuple)):
                                    for elt in node.value.elts:
                                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                            all_exports.add(elt.value)
        except Exception:
            pass
        return has_all_export, all_exports

    def _check_unused_imports(self, file_path: str, imports: Dict, references: Dict,
                             global_references: Dict, metadata: dict, has_all_export: bool,
                             all_exports: Set[str]) -> List[UnusedCodeResult]:
        """Проверить неиспользуемые импорты."""
        findings = []
        type_checking_imports = metadata.get("type_checking_imports", set())

        for name, (line_no, module) in imports.items():
            # Пропуск приватных импортов и TYPE_CHECKING импортов
            if name.startswith("_") or name in type_checking_imports:
                continue
            if has_all_export and name in all_exports:
                continue

            # Проверка использования
            is_referenced = name in references or name in global_references

            if not is_referenced:
                # Проверка на star import (неопределенность)
                star_imports = metadata.get("star_imports", set())
                if any(module.startswith(s) for s in star_imports):
                    findings.append(UnusedCodeResult(
                        file_path=file_path, line_no=line_no, name=name,
                        category="import", severity="INFO",
                        message=f"Потенциально неиспользуемый импорт '{name}' из '{module}' (обнаружен star import)",
                        context="UNCERTAIN: Star import может экспортировать это имя"
                    ))
                else:
                    findings.append(UnusedCodeResult(
                        file_path=file_path, line_no=line_no, name=name,
                        category="import", severity="ERROR",
                        message=f"Неиспользуемый импорт '{name}' из '{module}'"
                    ))

        return findings

    def _is_used_in_scope(self, name: str, definition_scope: str,
                         scoped_references: Dict[str, Set[str]],
                         definitions: Dict) -> bool:
        """
        Проверить, используется ли имя в области видимости определения или дочерних областях.
        Учитывает shadowing (перекрытие имен).
        """
        for ref_scope, refs in scoped_references.items():
            # Проверяем, является ли ref_scope потомком definition_scope
            if definition_scope == "":
                is_descendant = True
            elif ref_scope == definition_scope:
                is_descendant = True
            else:
                is_descendant = ref_scope.startswith(definition_scope + ".")
            
            if not is_descendant:
                continue

            if name in refs:
                # Нашли использование. Проверяем shadowing.
                shadowed = False
                curr = ref_scope
                while curr != definition_scope:
                    # Проверяем определение в текущей области
                    full_def_name = f"{curr}.{name}" if curr else name
                    if full_def_name in definitions:
                        shadowed = True
                        break
                    
                    if "." in curr:
                        curr = curr.rsplit(".", 1)[0]
                    else:
                        curr = ""
                        if curr == definition_scope: # Обработка случая выхода в корень
                            break
                
                if not shadowed:
                    return True
        return False

    def _check_unused_variables(self, file_path: str, definitions: Dict, metadata: dict,
                               scoped_references: Dict[str, Set[str]]) -> List[UnusedCodeResult]:
        """Проверить неиспользуемые переменные."""
        findings = []

        for name, (def_type, line_no, scope) in definitions.items():
            if def_type != "variable" or name.startswith("_"):
                continue

            base_name = name.split(".")[-1]
            
            is_referenced = self._is_used_in_scope(base_name, scope, scoped_references, definitions)

            if not is_referenced:
                # Проверка на динамические вызовы
                if metadata.get("has_dynamic_calls", False):
                    findings.append(UnusedCodeResult(
                        file_path=file_path, line_no=line_no, name=base_name,
                        category="variable", severity="INFO",
                        message=f"Потенциально неиспользуемая переменная '{base_name}'",
                        context="UNCERTAIN: Обнаружены динамические вызовы"
                    ))
                else:
                    findings.append(UnusedCodeResult(
                        file_path=file_path, line_no=line_no, name=base_name,
                        category="variable", severity="WARNING",
                        message=f"Неиспользуемая переменная '{base_name}'"
                    ))

        return findings

    def _check_unused_functions_classes(self, file_path: str, definitions: Dict, references: Dict,
                                        global_references: Dict, decorators: Dict,
                                        metadata: dict) -> List[UnusedCodeResult]:
        """Проверить неиспользуемые функции и классы."""
        findings = []

        for name, (def_type, line_no, scope) in definitions.items():
            if def_type not in ("function", "class"):
                continue

            base_name = name.split(".")[-1]

            # Пропуск dunder методов
            if base_name in DUNDER_METHODS:
                continue

            # Пропуск функций с декораторами фреймворков
            if base_name in decorators:
                decorator_list = decorators[base_name]
                if any(any(fw_dec in dec for fw_dec in FRAMEWORK_DECORATORS) for dec in decorator_list):
                    continue

            # Пропуск функций в main блоке
            if metadata.get("has_main_block", False):
                main_block_names = metadata.get("main_block_names", set())
                if base_name in main_block_names:
                    continue

            # Проверка использования
            is_referenced = (base_name in references or base_name in global_references or
                           name in global_references)

            # Для классов проверка инстанцирования
            if def_type == "class":
                class_refs = [ref for ref in global_references.keys()
                            if ref.startswith(base_name) or base_name in ref]
                if class_refs:
                    is_referenced = True

            if not is_referenced:
                if metadata.get("has_dynamic_calls", False):
                    findings.append(UnusedCodeResult(
                        file_path=file_path, line_no=line_no, name=base_name,
                        category=def_type, severity="INFO",
                        message=f"Потенциально неиспользуемый {def_type} '{base_name}'",
                        context="UNCERTAIN: Обнаружены динамические вызовы"
                    ))
                else:
                    findings.append(UnusedCodeResult(
                        file_path=file_path, line_no=line_no, name=base_name,
                        category=def_type, severity="ERROR",
                        message=f"Неиспользуемый {def_type} '{base_name}'"
                    ))

        return findings

    def _check_unused_parameters(self, file_path: str, definitions: Dict,
                                scoped_references: Dict[str, Set[str]]) -> List[UnusedCodeResult]:
        """Проверить неиспользуемые параметры функций."""
        findings = []

        for name, (def_type, line_no, func_scope) in definitions.items():
            if def_type != "parameter":
                continue

            parts = name.split(".")
            if len(parts) < 2:
                continue

            param_name = parts[-1]
            if param_name.startswith("_"):
                continue

            # Проверка использования параметра
            is_used = self._is_used_in_scope(param_name, func_scope, scoped_references, definitions)

            if not is_used:
                display_func_name = func_scope.split(".")[-1] if "." in func_scope else func_scope
                findings.append(UnusedCodeResult(
                    file_path=file_path, line_no=line_no, name=param_name,
                    category="parameter", severity="WARNING",
                    message=f"Неиспользуемый параметр '{param_name}' в функции '{display_func_name}'"
                ))

        return findings



# ============================================================================
# КОМАНДНАЯ СТРОКА ИНТЕРФЕЙС
# ============================================================================


def print_findings(findings: List[UnusedCodeResult], output_format: str = "text"):
    """Вывести результаты анализа в указанном формате."""
    if not findings:
        print("✓ Неиспользуемый код не найден!")
        return

    # Группировка по уровню серьезности
    errors = [f for f in findings if f.severity == "ERROR"]
    warnings = [f for f in findings if f.severity == "WARNING"]
    infos = [f for f in findings if f.severity == "INFO"]

    print(f"\n{'='*80}")
    print(f"Результаты анализа: {len(errors)} ошибок, {len(warnings)} предупреждений, {len(infos)} информационных")
    print(f"{'='*80}\n")

    if output_format == "json":
        _print_json_format(findings)
    else:
        _print_text_format(errors, warnings, infos)


def _print_text_format(errors: List[UnusedCodeResult], warnings: List[UnusedCodeResult],
                       infos: List[UnusedCodeResult]):
    """Вывести результаты в текстовом формате."""
    def print_group(title: str, group: List[UnusedCodeResult], severity: str):
        if not group:
            return
        print(f"\n{title} ({len(group)}):")
        print("-" * 80)
        for finding in sorted(group, key=lambda x: (x.file_path, x.line_no)):
            context_str = f" [{finding.context}]" if finding.context else ""
            print(f"  {severity}: {finding.file_path}:{finding.line_no}")
            print(f"    {finding.message}{context_str}")
            print()

    print_group("ОШИБКИ", errors, "ERROR")
    print_group("ПРЕДУПРЕЖДЕНИЯ", warnings, "WARNING")
    print_group("ИНФОРМАЦИЯ", infos, "INFO")


def _print_json_format(findings: List[UnusedCodeResult]):
    """Вывести результаты в JSON формате."""
    findings_dict = [
        {
            "file": f.file_path,
            "line": f.line_no,
            "name": f.name,
            "category": f.category,
            "severity": f.severity,
            "message": f.message,
            "context": f.context,
        }
        for f in findings
    ]
    print(json.dumps(findings_dict, indent=2, ensure_ascii=False))


def main():
    """Главная точка входа для CLI."""
    parser = argparse.ArgumentParser(
        description="Детектор Неиспользуемого Кода - Найти неиспользуемые импорты, переменные, функции и т.д."
    )
    parser.add_argument(
        "project_root",
        type=str,
        nargs="?",
        default=".",
        help="Корневая директория Python проекта для анализа (по умолчанию: текущая директория)",
    )
    parser.add_argument(
        "--output", "-o",
        choices=["text", "json"],
        default="text",
        help="Формат вывода (по умолчанию: text)",
    )
    parser.add_argument(
        "--db",
        type=str,
        help="Путь к SQLite базе данных для хранения результатов (по умолчанию: .unused_code.db в корне проекта)",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Сохранить результаты в базу данных",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Включить подробное логирование",
    )

    args = parser.parse_args()

    # Настройка логирования
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    # Проверка корневой директории проекта
    project_root = Path(args.project_root).resolve()
    if not project_root.exists():
        logging.error(f"Корневая директория проекта не существует: {project_root}")
        return 1

    if not project_root.is_dir():
        logging.error(f"Корневая директория проекта не является директорией: {project_root}")
        return 1

    # Создание конфигурации
    db_path = Path(args.db) if args.db else None
    config = AnalysisConfig(project_root=project_root, db_path=db_path)

    # Запуск анализа
    logging.info(f"Анализ проекта: {project_root}")
    analyzer = CodeAnalyzer(config)
    findings = analyzer.analyze_project()

    # Вывод результатов
    print_findings(findings, output_format=args.output)

    # Сохранение в базу данных, если запрошено
    if args.save:
        db = Database(config.db_path)
        try:
            run_id = db.save_run(
                project_root=str(project_root),
                files_scanned=len(analyzer.all_imports),
                findings=findings,
            )
            logging.info(f"Результаты сохранены в базу данных (run_id: {run_id})")
        finally:
            db.close()

    # Выход с кодом ошибки, если есть ошибки
    error_count = sum(1 for f in findings if f.severity == "ERROR")
    return 1 if error_count > 0 else 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
