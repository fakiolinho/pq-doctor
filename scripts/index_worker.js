const ORG = "postquantumindex.org";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const legacyPrefix = "/pq-index";
    if (
      url.hostname === "postquantumindex.com" ||
      url.hostname === "www.postquantumindex.com" ||
      url.hostname === `www.${ORG}`
    ) {
      url.protocol = "https:";
      url.hostname = ORG;
      if (url.pathname === legacyPrefix || url.pathname.startsWith(`${legacyPrefix}/`)) {
        url.pathname = url.pathname.slice(legacyPrefix.length) || "/";
      }
      return Response.redirect(url.toString(), 301);
    }
    if (url.pathname === legacyPrefix || url.pathname === `${legacyPrefix}/`) {
      url.pathname = "/";
      return Response.redirect(url.toString(), 301);
    }
    const rollingAliases = {
      "/arch-linux/latest/": "/arch-linux/rolling/",
      "/wolfi/latest/": "/wolfi/rolling/",
    };
    for (const [from, to] of Object.entries(rollingAliases)) {
      if (url.pathname === from.slice(0, -1) || url.pathname === from) {
        url.pathname = to;
        return Response.redirect(url.toString(), 301);
      }
    }
    if (url.pathname.startsWith(`${legacyPrefix}/`)) {
      url.pathname = url.pathname.slice(legacyPrefix.length);
      return Response.redirect(url.toString(), 301);
    }
    const response = await env.ASSETS.fetch(request);
    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("text/html")) {
      const headers = new Headers(response.headers);
      headers.set("Cache-Control", "no-cache");
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    }
    return response;
  },
};
