package org.postquantumindex.mobile;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.InputStream;
import org.json.JSONObject;
import java.net.URL;
import java.net.URLConnection;
import javax.net.ssl.HttpsURLConnection;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public class PlatformTest {
    @Test public void httpsUrlConnectionDefault() throws Exception {
        String url = InstrumentationRegistry.getArguments().getString("url", "https://10.0.2.2:8443/cdn-cgi/trace");
        boolean ok = false; String err = "";
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(15000); c.setReadTimeout(15000);
            c.setRequestMethod("GET");
            try (InputStream in = c.getInputStream()) { while (in.read() >= 0) {} }
            ok = c.getResponseCode() == 200;
        } catch (Throwable t) { err = t.toString(); }
        System.out.println("PQ_INDEX_RESULT={\"client\":\"HttpsURLConnection\",\"completed\":" + ok + ",\"error\":" + JSONObject.quote(err) + ",\"library_version\":\"" + System.getProperty("java.vm.version", "") + "\"}");
    }
}
