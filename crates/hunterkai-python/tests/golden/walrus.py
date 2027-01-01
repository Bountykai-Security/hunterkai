import re

if (m := re.match(pattern, text)):
    print(m.group(1))

while (chunk := stream.read(1024)):
    handle(chunk)

values = [y for x in data if (y := transform(x))]
print(y)
