package io.github.abdulelah0_0.ameen;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.Bundle;
import android.os.SystemClock;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

// Packaged exclusively in the isolated .smoke test application.
public final class Smoke extends Instrumentation {
    private volatile MainActivity activity;

    @Override public void callActivityOnResume(Activity current) {
        super.callActivityOnResume(current);
        if (current instanceof MainActivity) activity = (MainActivity) current;
    }

    @Override public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    private void check(String step, String js) throws Exception {
        long timeout = SystemClock.elapsedRealtime() + 45000;
        do {
            CountDownLatch ready = new CountDownLatch(1);
            String[] value = new String[1];
            runOnMainSync(() -> {
                MainActivity current = activity;
                if (current == null || current.isDestroyed()) { ready.countDown(); return; }
                current.web.evaluateJavascript(js, result -> {
                    value[0] = result;
                    ready.countDown();
                });
            });
            if (ready.await(5, TimeUnit.SECONDS) && "true".equals(value[0])) return;
            SystemClock.sleep(250);
        } while (SystemClock.elapsedRealtime() < timeout);
        CountDownLatch snapshot = new CountDownLatch(1);
        String[] details = { "no document" };
        runOnMainSync(() -> {
            MainActivity current = activity;
            if (current == null || current.isDestroyed()) { snapshot.countDown(); return; }
            current.web.evaluateJavascript("[document.readyState,document.title,document.body.childElementCount,"
                + "document.querySelectorAll('button').length,innerWidth]", value -> {
                details[0] = value;
                snapshot.countDown();
            });
        });
        snapshot.await(3, TimeUnit.SECONDS);
        throw new AssertionError(step + " " + details[0]);
    }

    private void click(String label) throws Exception {
        check(label, "(() => {const b=Array.from(document.querySelectorAll('button')).find(b=>"
            + "b.offsetWidth && !b.disabled && b.textContent.trim()==='" + label + "');"
            + "if(!b)return false;b.click();return true;})()");
    }

    @Override public void onStart() {
        Bundle result = new Bundle();
        try {
            startActivitySync(new Intent(getTargetContext(), MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            check("startup", "document.querySelectorAll('.phone-nav button').length===5");
            check("storage and export", "!!(crypto.subtle && indexedDB && document.documentElement.dataset.exportReady)");
            check("layout", "document.documentElement.scrollWidth <= innerWidth + 1");
            click("الرسائل");
            click("رسالة بنكية");
            click("تحليل مؤشرات الاحتيال");
            check("analysis", "document.body.innerText.includes('استعجال غير مبرر')");
            click("الخزنة");
            check("vault", "!!document.querySelector('input[type=password]')");
            result.putString("ameen","PASS");
            finish(Activity.RESULT_OK, result);
        } catch (Throwable e) {
            result.putString("ameen","FAIL " + e);
            finish(Activity.RESULT_CANCELED, result);
        }
    }
}
