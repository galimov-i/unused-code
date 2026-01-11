"""Example file to test the unused code detector."""

import os  # This should be flagged as unused
import sys
from typing import List  # This should be flagged as unused

# Unused variable
unused_var = 42

# Used variable
used_var = 10
print(used_var)

# Unused function
def unused_function():
    return "never called"

# Used function
def used_function():
    return "called"

result = used_function()

# Unused class
class UnusedClass:
    pass

# Used class
class UsedClass:
    def __init__(self):
        self.value = 1

obj = UsedClass()

# Function with unused parameter
def process(x, y, z):  # z is unused
    return x + y

# Function with all parameters used
def process_all(a, b):
    return a + b + 1

result2 = process_all(1, 2)
