# The reporter records every test and always ends with 0; evidence.py then judges its records.
cd "$TREE"
rm -rf "$OUT/suite"
"$WORK/venv/bin/python" tools/suite_report.py --out "$OUT/suite" --jobs 6 --test-timeout 300 --module-timeout 1200 $SUITE_MODULES
