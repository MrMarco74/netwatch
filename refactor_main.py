import re

with open('vm/webapp/main.py', 'r') as f:
    code = f.read()

# Update signature: def api_*(range: str = Query(...), ...) -> 
# Add `start: int | None = None, end: int | None = None`
# Then update the db.*(range, ...) to db.*(range, start, end, ...)

# Let's match all api functions
def repl_sig(m):
    sig = m.group(1)
    if 'range: str' in sig:
        return 'def ' + sig + ', start: int = None, end: int = None):'
    return m.group(0)

# Replace all def api_xxx(...): with start/end
code = re.sub(r'def (api_.*?)\):', repl_sig, code)

# Now we need to update the db. calls
# This is a bit tricky, but since all api functions just do `return db.function(range, ...)`
# We can find `db.\w+\(range` and replace it with `db.\w+\(range, start, end`
code = re.sub(r'(db\.\w+\()range(,|\))', r'\1range, start, end\2', code)

with open('vm/webapp/main.py', 'w') as f:
    f.write(code)
