# The mandatory security and platform modules alone, before the full suite. Judged like the suite, from their own records.
cd "$TREE"
rm -rf "$OUT/security"
"$WORK/runtime/python/bin/python3" tools/suite_report.py --out "$OUT/security" --jobs 6 --test-timeout 120 --module-timeout 300 $SECURITY_MODULES
