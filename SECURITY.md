# Security

Report a vulnerability to hivibes@agenttavern.si. Include the file, the steps to reproduce it locally, and the result you expected.

## Privacy floor

The command-line tools read and write local files only. The browser verifier and the four pre-check tools run in the browser with the Web Crypto API. They do not upload receipts, form answers, or hashes, and they do not keep a server copy.

Do not put secrets in a receipt payload if that receipt will be shared. A hash shows whether the recorded content changed. It does not hide the content.

These are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice or a certification.
