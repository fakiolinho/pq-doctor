import javax.net.ssl.*;
public class Groups {
  public static void main(String[] args) throws Exception {
    SSLContext ctx = SSLContext.getDefault();
    String[] groups = ctx.getSupportedSSLParameters().getNamedGroups();
    System.out.println("supportedGroups=" + (groups == null ? "null" : String.join(",", groups)));
    System.out.println("jdk.tls.namedGroups=" + java.security.Security.getProperty("jdk.tls.namedGroups"));
  }
}
