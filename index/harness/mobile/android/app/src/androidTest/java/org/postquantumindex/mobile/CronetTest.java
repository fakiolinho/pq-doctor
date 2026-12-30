package org.postquantumindex.mobile;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.chromium.net.CronetEngine;
import org.chromium.net.CronetException;
import org.chromium.net.UrlRequest;
import org.chromium.net.UrlResponseInfo;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class CronetTest {
    @Test public void cronetDefault() throws Exception {
        String url = InstrumentationRegistry.getArguments().getString("url", "https://10.0.2.2:8443/cdn-cgi/trace");
        CronetEngine engine = new CronetEngine.Builder(InstrumentationRegistry.getInstrumentation().getContext()).enableQuic(false).build();
        CountDownLatch latch = new CountDownLatch(1);
        final boolean[] ok = {false}; final String[] err = {""};
        engine.newUrlRequestBuilder(url, new UrlRequest.Callback() {
            public void onResponseStarted(UrlRequest r, UrlResponseInfo info) { ok[0] = info.getHttpStatusCode() == 200; r.read(new java.nio.ByteBuffer.allocateDirect(8192)); }
            public void onReadCompleted(UrlRequest r, UrlResponseInfo info, java.nio.ByteBuffer b) { b.clear(); r.read(b); }
            public void onSucceeded(UrlRequest r, UrlResponseInfo info) { latch.countDown(); }
            public void onFailed(UrlRequest r, UrlResponseInfo info, CronetException e) { err[0] = e.toString(); latch.countDown(); }
            public void onRedirectReceived(UrlRequest r, UrlResponseInfo i, String l) { r.followRedirect(); }
            public void onCanceled(UrlRequest r, UrlResponseInfo i) { latch.countDown(); }
        }, java.util.concurrent.Executors.newSingleThreadExecutor()).build().start();
        latch.await(30, TimeUnit.SECONDS); engine.shutdown();
        System.out.println("PQ_INDEX_RESULT={\"client\":\"Cronet\",\"completed\":" + ok[0] + ",\"error\":\"" + err[0].replace("\"", "'") + "\",\"library_version\":\"500.1.0\"}");
    }
}
