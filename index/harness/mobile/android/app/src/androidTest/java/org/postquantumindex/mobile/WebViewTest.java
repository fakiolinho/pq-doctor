package org.postquantumindex.mobile;

import android.app.Activity;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class WebViewTest {
    @Test public void systemWebViewLoadsHttps() throws Exception {
        String url = InstrumentationRegistry.getArguments().getString("url", "https://10.0.2.2:8443/cdn-cgi/trace");
        CountDownLatch latch = new CountDownLatch(1); final boolean[] ok = {false}; final String[] err = {""};
        Activity activity = androidx.test.core.app.ActivityScenario.launch(Activity.class).getActivity();
        activity.runOnUiThread(() -> {
            WebView w = new WebView(activity);
            w.getSettings().setJavaScriptEnabled(true);
            w.setWebViewClient(new WebViewClient() {
                @Override public void onPageFinished(WebView view, String u) { ok[0] = u.startsWith("https://"); latch.countDown(); }
                @Override public void onReceivedError(WebView view, int code, String d, String u) { err[0] = d; latch.countDown(); }
            });
            w.loadUrl(url);
        });
        latch.await(30, TimeUnit.SECONDS);
        System.out.println("PQ_INDEX_RESULT={\"client\":\"WebView\",\"completed\":" + ok[0] + ",\"error\":\"" + err[0].replace("\"", "'") + "\",\"library_version\":\"" + android.webkit.WebView.getCurrentWebViewPackage() + "\"}");
    }
}
