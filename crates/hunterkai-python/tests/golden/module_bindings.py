try:
    import json
except ImportError:
    import simplejson as json

if PY2:
    def helper():
        return 1
else:
    def helper():
        return 2

value = 1
value = 2

for loop_var in range(3):
    pass

temp = 1
del temp
