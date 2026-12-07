# Kayock Universal IT Toolkit v0.3.0

An offline technician’s toolbox for subnet math, conversions, JSON, text, ticket notes, and file integrity. Open `index.html` in a recent browser. There are no runtime dependencies or external APIs. Network and system command builders display text; they do not run anything.

## Suspicious File Inspector

Open **Security → Suspicious File Inspector** and select a file up to 32 MiB. PNG and JPEG receive structural checks: filename versus signature, bounded chunk/segment parsing, PNG checksums, metadata categories and sizes, and bytes after the image end. Other formats receive a checksum only. Metadata and trailers can be legitimate. No found clues is not a steganography, malware, or safety verdict. The inspector does not render the image, decode or extract payloads, or run anything. Structure and SHA-256 are computed from the same bytes.

## Network Before/After

Open **Networking → Network Before/After** and paste two English Windows `ipconfig /all` snapshots. Include adapter headings. The report shows changes to IP addresses, subnet mask, DNS order, default gateway, DHCP, and media state. It distinguishes a blank field from a field not shown. It does not identify a reboot or a hardware removal just because a heading is missing. It runs no commands, sends no data, and stores no snapshots. Review before copying into a ticket: the output can still contain internal IPs and adapter names.

## File integrity

Open **Security → File integrity** and choose a local file up to 2 GiB. Click **Check file** to compute SHA-256. To compare, first paste one of these from a trusted source:

- A raw 64-character SHA-256 digest.
- GNU `sha256sum` output with filenames, or BSD/OpenSSL `SHA256 (filename) = digest` lines.

A list must have exactly one matching filename (case-sensitive). If your file was renamed, paste the raw digest instead. **MATCH** means the bytes match that digest; it does not tell you who made the file or whether it is safe. **MISMATCH** means the digests differ. With no expected digest, the app only calculates, not verifies.

The tool processes one chunk at a time and never uploads or saves files. It works on an offline local copy and does not require the browser’s secure-context hashing API. Select another tool, clear, or cancel to stop a check. Other tools that use browser cryptography or the clipboard can still require a secure context.

The incremental SHA-256 implementation follows the [NIST Secure Hash Standard (FIPS 180-4)](https://csrc.nist.gov/pubs/fips/180-4/upd1/final). Node tests compare against its native SHA-256 implementation.

## Test

`node --test core.test.js integrity.test.js inspector.test.js network-diff.test.js`
