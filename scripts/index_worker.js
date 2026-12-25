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
    if (url.pathname.startsWith(`${legacyPrefix}/`)) {
      url.pathname = url.pathname.slice(legacyPrefix.length);
      return Response.redirect(url.toString(), 301);
    }
    return env.ASSETS.fetch(request);
  },
};
