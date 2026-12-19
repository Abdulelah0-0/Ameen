// The Android host transfers a private message port to the packaged document.
let exportPort: MessagePort | null = null;
let writing = false;

export function attachExportPort(port: MessagePort) {
  exportPort?.close();
  exportPort = port;
}

export function isAndroidApp() {
  return typeof location !== "undefined" && location.origin === "https://appassets.androidplatform.net";
}

export async function saveFile(blob: Blob, name: string): Promise<boolean> {
  if (!isAndroidApp()) {
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    return true;
  }
  const port = exportPort;
  if (!port || writing) throw new Error("تعذر بدء الحفظ. أعد المحاولة.");
  writing = true;
  try {
    return await new Promise<boolean>((resolve, reject) => {
      let offset = 0;
      const fail = () => reject(new Error("تعذّر حفظ الملف على الجهاز."));
      port.onmessageerror = fail;
      port.onmessage = async ({ data }) => {
        if (data === "cancel") return resolve(false);
        if (data === "saved" && offset === blob.size) return resolve(true);
        if (data !== "next") return fail();
        if (offset === blob.size) return port.postMessage("end");
        try {
          const bytes = new Uint8Array(await blob.slice(offset, offset + 49152).arrayBuffer());
          offset += bytes.length;
          port.postMessage("data:" + btoa(String.fromCharCode(...bytes)));
        } catch {
          port.postMessage("abort");
          fail();
        }
      };
      port.postMessage("save:" + JSON.stringify({ name, size: blob.size }));
    });
  } finally {
    port.onmessage = port.onmessageerror = null;
    writing = false;
  }
}
