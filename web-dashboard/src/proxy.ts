import { NextResponse, type NextRequest } from "next/server";
import { endpointOrigin } from "@/lib/server/http";

export function proxy(request: NextRequest) {
  try {
    const origin = endpointOrigin();
    if (request.headers.get("host") === new URL(origin).host &&
      (!request.headers.has("origin") || request.headers.get("origin") === origin)) {
      const result = NextResponse.next();
      result.headers.set("X-Frame-Options", "DENY");
      result.headers.set("Referrer-Policy", "no-referrer");
      result.headers.set("X-Content-Type-Options", "nosniff");
      return result;
    }
  } catch { /* Invalid local configuration fails closed. */ }
  return new NextResponse("Host o origine non autorizzati.", {
    status: 403, headers: { "Cache-Control": "no-store" },
  });
}

export const config = { matcher: ["/((?!api/live).*)"] };
