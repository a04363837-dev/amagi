#!/usr/bin/env python3
"""Extract the official aserti3-2d test vectors from Electrum ABC's tests/test_asert.py (data only: parsed with ast,
never executed). Output lines: run anchor_bits anchor_parent_time anchor_height time height expected_bits."""
import ast, sys
tree = ast.parse(open(sys.argv[1]).read())
for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]:
    blocks = call = None
    for st in fn.body:
        if isinstance(st, ast.Assign) and getattr(st.targets[0], "id", "") == "blocks": blocks = ast.literal_eval(st.value)
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call): call = [ast.literal_eval(a) for a in st.value.args[:3]]
    anchor_height, ref_time, ref_bits = call
    for h, t, b in blocks: print(fn.name, ref_bits, ref_time, anchor_height, t, h, b)
