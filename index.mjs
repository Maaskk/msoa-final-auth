import { issue } from "./security.mjs";
import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import {
  serve,
  database,
  get,
  put,
  all,
  assert,
  fail,
  id,
  now,
  txn,
} from "./runtime.mjs";
const db = database("auth");

function password(p, s = randomBytes(16).toString("hex")) {
  return s + ":" + scryptSync(p, s, 64).toString("hex");
}
function valid(p, h) {
  let [s, v] = h.split(":");
  return timingSafeEqual(Buffer.from(v, "hex"), scryptSync(p, s, 64));
}
function safe(u) {
  return { id: u.id, name: u.name, email: u.email, role: u.role };
}
if (
  process.env.DEMO_CUSTOMER === "1" &&
  !all(db).some((u) => u.email === "demo@msoa.shop")
) {
  put(db, {
    type: "user",
    id: id(),
    role: "CUSTOMER",
    email: "demo@msoa.shop",
    name: "Demo Customer",
    password: password("demo123"),
  });
}
serve("auth", async (req, url, b) => {
  const p = url.pathname;
  if (req.method === "POST" && p === "/api/auth/register")
    return txn(db, () => {
      assert(
        typeof b.name === "string" &&
          b.name.trim() &&
          typeof b.email === "string" &&
          /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.email) &&
          typeof b.password === "string" &&
          b.password.length >= 6,
        "Name, valid email and password (6 characters minimum) required",
      );
      let email = b.email.trim().toLowerCase();
      assert(
        !all(db).some((x) => x.type === "user" && x.email === email),
        "Email already registered",
        409,
      );
      return safe(
        put(db, {
          id: id(),
          type: "user",
          name: b.name.trim(),
          email,
          role: "CUSTOMER",
          password: password(b.password),
        }),
      );
    });
  if (req.method === "POST" && p === "/api/auth/login") {
    assert(
      typeof b.email === "string" && typeof b.password === "string",
      "Invalid credentials",
      401,
    );
    let u = all(db).find(
      (x) => x.type === "user" && x.email === b.email.trim().toLowerCase(),
    );
    assert(
      u && valid(b.password, u.password),
      "Invalid email or password",
      401,
    );
    return { user: safe(u), token: issue(u.id, u.role) };
  }
  if (p === "/api/auth/me" && req.method === "GET") {
    const user = get(db, req.user.id);
    assert(user?.type === "user", "User not found", 401);
    return safe(user);
  }
  if (p === "/api/auth/logout" && req.method === "POST")
    return { success: true };
  fail(404, "Not found");
});
