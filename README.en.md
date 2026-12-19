<p align="center">
  <img src="public/icon-192.png" width="84" height="84" alt="Ameen logo">
</p>
<h1 align="center">Ameen · أمين</h1>
<p align="center"><strong>Privacy and security tools with an Arabic interface</strong><br>v1.0.0 · Android + Web</p>
<p align="center"><a href="README.md">العربية</a> · <a href="CHANGELOG.md">Release notes</a> · <a href="SECURITY.md">Security reports</a></p>

A message claims your account will be frozen unless you act immediately. What should you check first? Paste a sample into Ameen to see which phrases apply pressure, what makes the link suspicious, and how to verify the request independently.

## Android download

[Download the APK](https://github.com/Abdulelah0-0/Ameen/releases/download/v1.0.0/Ameen-1.0.0.apk) · [SHA-256](https://github.com/Abdulelah0-0/Ameen/releases/download/v1.0.0/Ameen-1.0.0.apk.sha256) · [Build instructions](android/README.md)

Use Android 10 or later with an up-to-date Android System WebView. Open the APK and follow the system prompts. The bottom bar provides Home, Messages, Files, Vault and More. Android and the web browser keep separate vaults. Use an encrypted backup and its original passphrase to transfer data. Back up your destination before restoring or uninstalling.

**Start with synthetic data.** Ameen has yet to undergo an independent security audit. Its rules can miss threats and flag legitimate messages. The interface is in Arabic. This guide includes the Arabic labels you need to follow along.

*Web screenshots below show the previous beta.*

![Ameen dashboard with setup progress and shortcuts](docs/screenshots/dashboard.jpg)

## Try the message analyzer

1. Open **محلل الاحتيال** (Fraud analyzer) and select **رسالة بنكية** (Bank message).
2. Click **تحليل مؤشرات الاحتيال** (Analyze indicators). The built-in example asks for a verification code and threatens to suspend the account. Review each warning and the suggested response.
3. Switch to **رسالة طبيعية** (Ordinary message) and run the check again. Compare the explanations. A low score cannot guarantee that a link is safe.

![The example shows the message alongside five warning signs](docs/screenshots/analysis.jpg)

## Explore the tools

| Tool | What you can try |
| --- | --- |
| Encrypted vault | Save a sample note, export an encrypted backup and restore it with the original passphrase. |
| Files and email | Compare file signatures with extensions, calculate SHA-256 and inspect links and authentication headers in an EML file. |
| Password checks | Estimate strength locally and optionally check for known exposures. |
| Awareness center | Take a short quiz and track your progress. |
| SOC lab | Follow synthetic events through detection, correlation and a simulated response. |
| Security program | Record sample risks and recovery plans, then review indicative control mappings. |

![The SOC lab shows a simulated incident workflow and four training scenarios](docs/screenshots/lab.jpg)

## Run locally

Install [Node.js](https://nodejs.org/) 22.19 or later with npm. Run these commands in Windows PowerShell or a Linux terminal. If you downloaded a source archive, extract it, open the folder containing `package.json` and start at `npm ci`.

```sh
git clone https://github.com/Abdulelah0-0/Ameen.git
cd Ameen
npm ci
npm run dev
```

Open [the development server](http://127.0.0.1:5173). For a production preview, stop the development server and run the following commands. Open [the preview](http://127.0.0.1:4173).

```sh
npm run build
npm start
```

## Privacy and scope

- The browser runs the analysis locally using rules. No account, AI model or AI service key is required.
- An optional Pwned Passwords lookup sends the first five characters of a SHA-1 hash after consent. The browser compares the remaining hash locally. The service can see the connection's IP address.
- The vault uses IndexedDB. New vaults use AES-256-GCM and PBKDF2-HMAC-SHA-256 with 600,000 iterations. The browser profile, protocol, hostname and port determine which storage you can access.
- Export an encrypted backup before changing addresses or clearing site data. **Restoring a backup replaces the current vault.** Back up the destination first and keep the original passphrase. A lost passphrase cannot be recovered.
- File analysis covers selected files only. The dashboard tracks setup progress. The SOC lab simulates actions without monitoring or isolating devices. Control mappings are educational and confer no certification.

## Development and feedback

```sh
npm run lint
npm run typecheck
npm test
npm audit --audit-level=high
```

The test command builds the application, checks the rendered page and exercises backup restoration, offline caching, the security program and the SOC simulator. CI targets Windows and Linux.

Report usability issues through [Issues](https://github.com/Abdulelah0-0/Ameen/issues) with your browser, operating system and a synthetic example. Follow the [security reporting policy](SECURITY.md) for sensitive reports.

AI tools assisted development. The owner has not selected a public reuse license for the source code. Dependencies retain their respective licenses.
