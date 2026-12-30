package org.postquantumindex.mobile;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.json.JSONObject;

@RunWith(AndroidJUnit4.class)
public class OkHttpTest {
    @Test public void okHttpDefault() {
        String url = InstrumentationRegistry.getArguments().getString("url", "https://10.0.2.2:8443/cdn-cgi/trace");
        boolean ok = false; String err = "";
        try (Response r = new OkHttpClient().newCall(new Request.Builder().url(url).build()).execute()) {
            ok = r.isSuccessful();
        } catch (Throwable t) { err = t.toString(); }
        System.out.println("PQ_INDEX_RESULT={\"client\":\"OkHttp\",\"completed\":" + ok + ",\"error\":" + JSONObject.quote(err) + ",\"library_version\":\"" + OkHttpClient.class.getPackage().getImplementationVersion() + "\"}");
    }
}
