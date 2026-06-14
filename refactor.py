import re

with open('vm/webapp/db.py', 'r') as f:
    code = f.read()

# 1. Add get_time_bounds after range_seconds
bounds_func = """def get_time_bounds(range_key: str, start: int | None = None, end: int | None = None) -> tuple[int, int]:
    if start is not None and end is not None:
        return start, end
    end_ts = int(time.time())
    start_ts = end_ts - range_seconds(range_key)
    return start_ts, end_ts
"""
code = code.replace('def range_seconds(range_key: str) -> int:\n    return RANGES.get(range_key, RANGES["1h"])\n',
                    'def range_seconds(range_key: str) -> int:\n    return RANGES.get(range_key, RANGES["1h"])\n\n\n' + bounds_func)

# 2. Update function signatures
code = re.sub(r'def (\w+)\(range_key: str(.*?)\) -> (.*?):',
              r'def \1(range_key: str\2, start: int | None = None, end: int | None = None) -> \3:', code)

code = re.sub(r'def (\w+)\(code: str, range_key: str(.*?)\) -> (.*?):',
              r'def \1(code: str, range_key: str\2, start: int | None = None, end: int | None = None) -> \3:', code)

# 3. Replace cutoff logic
code = re.sub(r' +cutoff = int\(time\.time\(\)\) - range_seconds\(range_key\)\n',
              r'    start_ts, end_ts = get_time_bounds(range_key, start, end)\n', code)

# 4. Replace SQL WHERE clause
code = code.replace('last_seen >= ?', 'last_seen >= ? AND last_seen <= ?')
code = code.replace('ts >= ?', 'ts >= ? AND ts <= ?')

# 5. Replace execute arguments
code = re.sub(r'\(\s*cutoff\s*,\s*\)', r'(start_ts, end_ts)', code)
code = re.sub(r'\(\s*cutoff\s*,\s*', r'(start_ts, end_ts, ', code)

# Fix internal_peers where `cutoff` was passed but now `(start_ts, end_ts)`
# It uses: (cutoff, device, device) -> (start_ts, end_ts, device, device)

with open('vm/webapp/db.py', 'w') as f:
    f.write(code)
