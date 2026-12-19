package io.github.abdulelah0_0.ameen;

import android.app.Activity;
import android.content.Intent;
import android.content.ClipData;
import android.net.Uri;
import android.os.Bundle;
import android.util.Base64;
import android.view.View;
import android.view.WindowManager;
import android.webkit.*;
import android.widget.FrameLayout;
import android.widget.Toast;
import java.io.*;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    static final String ORIGIN = "https://appassets.androidplatform.net";
    static final String HOME = ORIGIN + "/index.html";
    static final String POLICY = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        + "img-src 'self' data: blob:; font-src 'self' data:; connect-src https://api.pwnedpasswords.com; "
        + "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'";
    private static final int PICK = 20, SAVE = 21;
    private final ExecutorService files = Executors.newSingleThreadExecutor();
    private ValueCallback<Uri[]> chooser;
    private boolean multiple;
    private WebMessagePort port;
    private boolean saving;
    private long remaining;
    private OutputStream stream;
    WebView web;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(0xfff3f7f6);
        web = new WebView(this);
        root.addView(web);
        setContentView(root);
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            getWindow().setDecorFitsSystemWindows(false);
            root.setOnApplyWindowInsetsListener((v, insets) -> {
                android.graphics.Insets area = insets.getInsets(android.view.WindowInsets.Type.systemBars()
                    | android.view.WindowInsets.Type.displayCutout() | android.view.WindowInsets.Type.ime());
                v.setPadding(area.left, area.top, area.right, area.bottom);
                return android.view.WindowInsets.CONSUMED;
            });
            root.requestApplyInsets();
        }
        web.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setGeolocationEnabled(false);
        settings.setCacheMode(WebSettings.LOAD_NO_CACHE);
        CookieManager.getInstance().setAcceptCookie(false);
        web.setWebViewClient(new WebViewClient() {
            @Override public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest req) {
                Uri uri = req.getUrl();
                if (("GET".equals(req.getMethod()) || "OPTIONS".equals(req.getMethod())) && !req.isForMainFrame()
                        && uri.toString().matches("https://api\\.pwnedpasswords\\.com/range/[a-fA-F0-9]{5}")) return null;
                if ("GET".equals(req.getMethod()) && uri.toString().startsWith(ORIGIN + "/")
                        && uri.getEncodedPath().matches("/[A-Za-z0-9_-]+\\.(html|css|js|png|svg)")
                        && (!req.isForMainFrame() || HOME.equals(uri.toString()))) {
                    String file = uri.getEncodedPath().substring(1);
                    String mime = file.endsWith(".js") ? "text/javascript" : file.endsWith(".css") ? "text/css"
                        : file.endsWith(".png") ? "image/png" : file.endsWith(".svg") ? "image/svg+xml" : "text/html";
                    Map<String,String> headers = new HashMap<>();
                    headers.put("Content-Security-Policy", POLICY);
                    headers.put("X-Content-Type-Options", "nosniff");
                    headers.put("Referrer-Policy", "no-referrer");
                    try {
                        return new WebResourceResponse(mime, mime.startsWith("image/") ? null : "UTF-8",
                            200, "OK", headers, getAssets().open(file));
                    } catch (IOException ignored) { }
                }
                return new WebResourceResponse("text/plain", "UTF-8", 403, "Blocked",
                    Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }

            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest req) {
                Uri uri = req.getUrl();
                if (req.isForMainFrame() && req.hasGesture() && "https".equals(uri.getScheme())
                        && !uri.toString().startsWith(ORIGIN + "/")) {
                    try { startActivity(new Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE)); }
                    catch (android.content.ActivityNotFoundException ignored) { toast("لا يوجد متصفح لفتح الرابط"); }
                }
                return true;
            }

            @Override public void onPageFinished(WebView v, String url) {
                if (!HOME.equals(url) || !HOME.equals(v.getUrl()) || port != null) return;
                WebMessagePort[] pair = v.createWebMessageChannel();
                port = pair[0];
                port.setWebMessageCallback(new WebMessagePort.WebMessageCallback() {
                    @Override public void onMessage(WebMessagePort p, WebMessage message) {
                        receive(message.getData());
                    }
                });
                v.postWebMessage(new WebMessage("ameen:save", new WebMessagePort[]{pair[1]}), Uri.parse(ORIGIN));
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> cb, FileChooserParams params) {
                if (!HOME.equals(view.getUrl()) || chooser != null || saving) { cb.onReceiveValue(null); return true; }
                chooser = cb;
                multiple = params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE;
                Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*").putExtra(Intent.EXTRA_ALLOW_MULTIPLE, multiple);
                try { startActivityForResult(pick, PICK); }
                catch (RuntimeException e) { chooser = null; cb.onReceiveValue(null); toast("تعذّر اختيار الملف"); }
                return true;
            }
        });
        web.loadUrl(HOME);
    }

    private void toast(String text) { Toast.makeText(this, text, Toast.LENGTH_LONG).show(); }

    private void reply(String status) {
        if (!"next".equals(status)) saving = false;
        if (port != null) port.postMessage(new WebMessage(status));
    }

    private void receive(String message) {
        if (message == null || !HOME.equals(web.getUrl())) return;
        if (!saving && chooser == null && message.startsWith("save:")) {
            try {
                JSONObject info = new JSONObject(message.substring(5));
                String name = info.getString("name").replaceAll("[/\\\\\\p{Cntrl}\\p{Cf}]", "_").trim();
                remaining = info.getLong("size");
                if (remaining < 0 || name.isEmpty() || name.length() > 240) throw new IOException();
                saving = true;
                startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE, name), SAVE);
            } catch (Exception e) { reply("error"); }
        } else if (saving) {
            files.execute(() -> {
                try {
                    if (stream == null) throw new IOException();
                    if ("end".equals(message) && remaining == 0) {
                        stream.close();
                        stream = null;
                        runOnUiThread(() -> reply("saved"));
                    } else {
                        if (!message.startsWith("data:") || message.length() > 65541) throw new IOException();
                        byte[] bytes = Base64.decode(message.substring(5), Base64.NO_WRAP);
                        if (bytes.length == 0 || bytes.length > remaining) throw new IOException();
                        stream.write(bytes);
                        remaining -= bytes.length;
                        runOnUiThread(() -> reply("next"));
                    }
                } catch (Exception e) { closeStream(); runOnUiThread(() -> reply("error")); }
            });
        } else reply("error");
    }

    private void closeStream() {
        try { if (stream != null) stream.close(); } catch (IOException ignored) { }
        stream = null;
    }

    private boolean document(Uri uri, int mode) {
        return uri != null && "content".equals(uri.getScheme())
            && checkUriPermission(uri, android.os.Process.myPid(), android.os.Process.myUid(), mode)
                == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        Uri uri = result == RESULT_OK && data != null ? data.getData() : null;
        if (code == PICK && chooser != null) {
            List<Uri> selected = new ArrayList<>();
            if (document(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)) selected.add(uri);
            ClipData clip = result == RESULT_OK && data != null ? data.getClipData() : null;
            if (multiple && clip != null) {
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri item = clip.getItemAt(i).getUri();
                    if (document(item, Intent.FLAG_GRANT_READ_URI_PERMISSION) && !selected.contains(item)) selected.add(item);
                }
            }
            chooser.onReceiveValue(selected.isEmpty() ? null : selected.toArray(new Uri[0]));
            chooser = null;
        } else if (code == SAVE && saving) {
            if (result != RESULT_OK) { reply("cancel"); return; }
            if (!document(uri, Intent.FLAG_GRANT_WRITE_URI_PERMISSION)) { reply("error"); return; }
            files.execute(() -> {
                try {
                    stream = getContentResolver().openOutputStream(uri, "wt");
                    if (stream == null) throw new IOException();
                    runOnUiThread(() -> reply("next"));
                } catch (Exception e) { runOnUiThread(() -> reply("error")); }
            });
        }
    }

    @Override protected void onDestroy() {
        if (chooser != null) chooser.onReceiveValue(null);
        if (port != null) { port.close(); port = null; }
        files.execute(this::closeStream);
        files.shutdown();
        web.destroy();
        super.onDestroy();
    }
}
