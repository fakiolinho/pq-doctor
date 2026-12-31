package org.postquantumindex.device;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import java.io.InputStream;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;

public class DeviceProbeActivity extends Activity {
    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView view = new TextView(this);
        setContentView(view);
        String url = getIntent().getStringExtra("url");
        if (url == null) { view.setText("Pass --es url https://<host>:8443/cdn-cgi/trace"); return; }
        new Thread(() -> {
            String result;
            try {
                HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
                c.setConnectTimeout(15000); c.setReadTimeout(15000);
                try (InputStream in = c.getInputStream()) { while (in.read() >= 0) {} }
                result = "HTTP " + c.getResponseCode() + " " + url;
            } catch (Throwable t) { result = "Error: " + t; }
            String line = result;
            runOnUiThread(() -> view.setText(line));
            System.out.println("PQ_DEVICE_RESULT=" + line);
        }).start();
    }
}
