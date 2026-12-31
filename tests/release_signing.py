"""Guard the release/CI trust boundary without a keystore."""
from pathlib import Path
ci = Path('.github/workflows/ci.yml').read_text()
release = Path('.github/workflows/release.yml').read_text()
assert 'keytool -genkeypair' not in ci and 'PREVIEW_PASS' not in ci
assert 'secrets.ANDROID_' not in ci
assert 'environment: android-release' in release
assert 'keytool -genkeypair' not in release
sign = release.split('  sign_android:',1)[1].split('  bundle:',1)[0]
assert 'actions/checkout' not in sign and 'gradle ' not in sign
assert "github.event_name == 'push'" in sign and "refs/tags/v" in sign
assert 'apksigner verify' in sign and 'ANDROID_KEYSTORE_B64' in sign
assert 'ANDROID_KEYSTORE_PASSWORD' in sign and 'EXPECTED_SIGNER' in sign
assert '--prerelease' not in release and '--draft' in release
assert 'versionCode' in release and 'SHA256SUMS.txt' in release
print('PASS: isolated tag-only signing; no CI release credentials')
