"""Test-only Python oracle: the upstream host/verify.py, one request per stdin line.
Line: <pk> <msg> <ctx> <sig> in hex ("-" for empty). Prints 0 or 1.
Usage: python3 -I verify_py.py <path to bonsai checkout>"""
import sys
sys.path.insert(0, sys.argv[1] + "/host")
from verify import verify  # noqa: E402

h = lambda s: b"" if s == "-" else bytes.fromhex(s)
for line in sys.stdin:
    pk, msg, ctx, sig = line.split()
    # Python order: (public_key, message, signature, context).
    print(int(bool(verify(h(pk), h(msg), h(sig), h(ctx)))), flush=True)
