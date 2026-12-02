export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        await env.DB.prepare("SELECT 1").first();

        return Response.json({
          success: true,
          worker: "running",
          database: "connected"
        });
      } catch (error) {
        return Response.json({
          success: false,
          worker: "running",
          database: "error"
        }, { status: 500 });
      }
    }

    return env.ASSETS.fetch(request);
  }
};
