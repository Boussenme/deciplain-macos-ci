# The reporter records every test and always ends with 0; evidence.py then judges its records.
cd "$TREE"
rm -rf "$OUT/suite"
"$WORK/runtime/python/bin/python3" tools/suite_report.py --out "$OUT/suite" --jobs 6 --test-timeout 120 --module-timeout 600 $SUITE_MODULES
