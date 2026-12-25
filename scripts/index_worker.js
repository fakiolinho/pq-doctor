const ORG = "postquantumindex.org";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (
      url.hostname === "postquantumindex.com" ||
      url.hostname === "www.postquantumindex.com" ||
      url.hostname === `www.${ORG}`
    ) {
      url.protocol = "https:";
      url.hostname = ORG;
      return Response.redirect(url.toString(), 301);
    }
    return env.ASSETS.fetch(request);
  },
};
