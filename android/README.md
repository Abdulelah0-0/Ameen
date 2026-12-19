# Ameen for Android · أمين لأندرويد

يتطلب التطبيق أندرويد 10 أو أحدث ومكوّن Android System WebView محدّثًا. تعمل واجهة أمين من داخل الحزمة. اختر الملفات بنفسك من منتقي النظام. صدّر نسخة مشفّرة من الخزنة قبل حذف التطبيق أو مسح البيانات. احتفظ بعبارة المرور الأصلية في مكان منفصل.

## Build

Use Node.js 22.19+, JDK 17 or 21, and the Android SDK. Set JAVA_HOME and ANDROID_HOME. Run from the repository root.

```sh
sdkmanager "platforms;android-36" "build-tools;36.0.0" "platform-tools"
npm ci
npm run android
adb install dist/android/test.apk
```

Each test build generates a new temporary certificate. Use a disposable emulator for testing. An existing installation with a different certificate cannot be updated in place. Never uninstall a copy containing important data without verifying a backup first.

## Smoke test

Use a portrait phone emulator with a current WebView. This build uses the separate package suffix `.smoke`. It opens the app, checks for secure browser APIs, the export channel and phone layout, analyzes a synthetic message and opens the vault screen.

```sh
npm run android -- --smoke
adb install dist/android/smoke.apk
adb shell am instrument -w io.github.abdulelah0_0.ameen.smoke/io.github.abdulelah0_0.ameen.Smoke
```

Look for `ameen=PASS`. Also check the system picker, cancellation, export, restore, screen rotation and background lock manually with synthetic data before relying on a particular device.

## Releases

Keep a private PKCS12 keystore with alias `ameen` outside the checkout. Supply its absolute path as `AMEEN_KEYSTORE` and its password as `AMEEN_STORE_PASSWORD` through the local signing environment. Keep secure offline backups. Reuse the same signing identity for updates, increment versionCode and align versionName with package.json.

```sh
npm run android -- --release
```

The build verifies the signature and alignment, then writes the signed APK and its SHA-256 file under `dist/android`. Copy both before rebuilding. Only these two files are intended for distribution. Never upload the keystore or its password to a release or the repository.

## Boundaries

The WebView loads bundled assets at a private local origin. The only manifest permission is INTERNET. The optional password exposure query uses the Pwned Passwords range API. External HTTPS links open in the system browser. The OS document picker grants access to selected files. Cloud document providers may sync files according to their own settings. Android and the desktop browser have independent storage.
