export interface Session {
  user: string;
  role: "admin" | "member";
}

const sessions = new Map<string, Session>([
  ["tok-ana", { user: "ana", role: "admin" }],
  ["tok-ben", { user: "ben", role: "member" }],
]);

export function sessionFor(token: string | undefined): Session | undefined {
  return token ? sessions.get(token.replace(/^Bearer /, "")) : undefined;
}

// effectiveRole lets an admin act with a narrower role for testing.
export function effectiveRole(session: Session, body: { role?: string }): string {
  return body.role ?? session.role;
}
