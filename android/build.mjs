import { build } from "vite";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const source = fileURLToPath(new URL(".", import.meta.url));
const out = resolve(source, "../dist/android");
const assets = join(out, "assets");
const version = JSON.parse(readFileSync(join(source,"../package.json"), "utf8")).version;
const env = process.env;
const sdk = env.ANDROID_HOME || env.ANDROID_SDK_ROOT || "";
const tools = env.AMEEN_BUILD_TOOLS || join(sdk, "build-tools", "36.0.0");
const platform = env.AMEEN_ANDROID_JAR || join(sdk,"platforms","android-36","android.jar");
const jdk = env.JAVA_HOME ? join(env.JAVA_HOME,"bin") : "";
const manifest = readFileSync(join(source, "AndroidManifest.xml"),"utf8");
if (!manifest.includes('android:versionName="' + version + '"')) throw Error("Version mismatch");
const run = (file, ...args) => execFileSync(file, args, { cwd: out, stdio: "inherit" });
const java = (...args) => run(join(jdk,"java"), ...args);
const tool = (name, ...args) => run(join(tools,name), ...args);
const signer = (...args) => java("-jar", join(tools,"lib","apksigner.jar"), ...args);
const smoke = process.argv.includes("--smoke");
const release = process.argv.includes("--release");
if (smoke && release) throw Error("Instrumentation must never be shipped.");
if (release && (!env.AMEEN_KEYSTORE || !env.AMEEN_STORE_PASSWORD)) throw Error("Missing private signing configuration");
rmSync(out, { force: true, recursive: true });
for (const path of ["res/drawable-nodpi","classes","assets"]) mkdirSync(join(out,path),{ recursive: true });
await build({
  configFile: false, root: source, publicDir: false,
  build: {
    outDir: assets, emptyOutDir: true, target: "chrome100", modulePreload: false,
    rollupOptions: { output: { entryFileNames: "mobile.js", assetFileNames: "[name][extname]", chunkFileNames:"[name].js" } }
  }
});
if (process.argv.includes("--web")) process.exit(0);
const sources = [join(source,"MainActivity.java")];
let xml = manifest;
if (smoke) {
  sources.push(join(source,"Smoke.java"));
  xml = xml.replaceAll("io.github.abdulelah0_0.ameen", "io.github.abdulelah0_0.ameen.smoke")
    .replace('android:name=".MainActivity"', 'android:name="io.github.abdulelah0_0.ameen.MainActivity"')
    .replace("</manifest>", '<instrumentation android:name="io.github.abdulelah0_0.ameen.Smoke" android:targetPackage="io.github.abdulelah0_0.ameen.smoke"/></manifest>');
}
writeFileSync(join(out,"AndroidManifest.xml"),xml);
copyFileSync(join(source,"../public/icon-512.png"),join(out,"res/drawable-nodpi/ameen.png"));
tool("aapt2", "compile", "--dir", "res", "-o", "resources.zip");
tool("aapt2", "link", "-I", platform, "--manifest", "AndroidManifest.xml", "-A", "assets", "-o", "package.apk", "resources.zip");
run(join(jdk,"javac"), "-encoding","UTF-8","-source","8","-target","8","-bootclasspath", join(tools,"core-lambda-stubs.jar") + (process.platform === "win32" ? ";" : ":") + platform,"-d","classes", ...sources);
const classes = readdirSync(join(out,"classes"), { recursive: true }).filter(name => name.endsWith(".class"));
java("-cp", join(tools,"lib","d8.jar"),"com.android.tools.r8.D8","--release","--lib",platform,"--min-api","29","--output",".",...classes.map(name=>join("classes",name)));
tool("aapt", "add", "package.apk", "classes.dex");
tool("zipalign", "-f", "4", "package.apk", "aligned.apk");
if (!release) {
  run(join(jdk,"keytool"),"-genkeypair","-keystore","test.p12","-storepass","android","-alias","ameen","-keyalg","RSA","-validity","10","-dname","CN=Local test");
}
const apk = release ? "Ameen-" + version + ".apk" : smoke ? "smoke.apk" : "test.apk";
signer("sign","--ks",release ? resolve(env.AMEEN_KEYSTORE) : "test.p12","--ks-key-alias","ameen",
    "--ks-pass",release ? "env:AMEEN_STORE_PASSWORD" : "pass:android","--out",apk,"aligned.apk");
signer("verify","--verbose","--print-certs",apk);
tool("zipalign","-c","4",apk);
const sha = createHash("sha256").update(readFileSync(join(out, apk))).digest("hex");
writeFileSync(join(out,apk+".sha256"),sha+"  "+apk+"\n");
console.log(apk, sha);
