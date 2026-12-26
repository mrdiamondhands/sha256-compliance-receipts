# Contributing

Thank you for helping with this kit.

1. Keep the receipt format stable. A change to canonical JSON, field names, or hash inputs needs a new `schema_version` and new vectors.
2. Keep Python, Node.js, and the browser kit byte-for-byte aligned. Run both test suites before opening a change:

```bash
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
```

3. Use the standard library and `node:crypto` only. Do not add package dependencies.
4. Browser tools must keep working offline, with no network calls.
5. Describe receipts as SHA-256 hash-chained tamper-evident receipts, and keep the note that they are not a SEC Rule 17a-4 compliant recordkeeping archive.
6. Keep the scope line: A documented human-review record, not legal advice or a certification.

By contributing, you agree that your contribution is licensed under the MIT License.
