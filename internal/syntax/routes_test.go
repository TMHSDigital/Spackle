package syntax

import (
	"context"
	"reflect"
	"testing"
)

func routesOf(t *testing.T, rel, lang, src string) []Route {
	t.Helper()
	f, err := ParseFile(context.Background(), rel, lang, src)
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	for i := range f.Routes {
		f.Routes[i].Line = 0 // compared separately where it matters
	}
	return f.Routes
}

func TestGoRoutes(t *testing.T) {
	src := `package main

const itemsPath = "/items"

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/{id}", health)
	mux.Handle(itemsPath, itemsHandler{})
	r := gin.Default()
	api := r.Group("/api")
	v1 := api.Group("/v1")
	v1.POST("/users", createUser)
	c := chi.NewRouter()
	c.Route("/admin", func(r chi.Router) {
		r.Get("/stats", func(w http.ResponseWriter, req *http.Request) {})
	})
	w.Header().Get("X-Token")
	cache.Get("key")
}
`
	got := routesOf(t, "main.go", "go", src)
	want := []Route{
		{Method: "GET", Path: "/health/{id}", Handler: "health", From: "router-call"},
		{Path: "/items", Handler: "itemsHandler{}", From: "router-call"},
		{Method: "POST", Path: "/api/v1/users", Handler: "createUser", From: "group"},
		{Method: "GET", Path: "/admin/stats", Handler: "<inline>", From: "group"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("go routes:\n got %+v\nwant %+v", got, want)
	}
}

func TestPythonRoutes(t *testing.T) {
	src := `from flask import Flask
app = Flask(__name__)
SEARCH = "/search"

@app.route(SEARCH, methods=["POST"])
def search():
    pass

@router.get("/items/{item_id}")
async def read_item(item_id: int):
    pass

@app.route(f"/x/{v}")
def dynamic():
    pass

urlpatterns = [
    path("users/<int:pk>/", views.user_detail),
    re_path(r"^legacy/$", views.legacy),
]
`
	got := routesOf(t, "app.py", "python", src)
	want := []Route{
		{Method: "POST", Path: "/search", Handler: "search", From: "decorator"},
		{Method: "GET", Path: "/items/{item_id}", Handler: "read_item", From: "decorator"},
		{Path: "/users/<int:pk>/", Handler: "views.user_detail", From: "url-pattern"},
		{Path: "^legacy/$", Handler: "views.legacy", From: "url-pattern"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("python routes:\n got %+v\nwant %+v", got, want)
	}
}

func TestScriptRoutes(t *testing.T) {
	src := `const express = require("express");
const web = express();
const users = express.Router();
const BASE = "/status";
users.get("/:id", getUser);
users.post("/", async (req, res) => {});
web.use("/api/users", users);
web.get(BASE, status);
web.use(express.json());
other.get("/not-a-router", x);
fastify.route({ method: "PUT", url: "/things", handler: put });
`
	got := routesOf(t, "server.js", "javascript", src)
	want := []Route{
		{Method: "GET", Path: "/api/users/:id", Handler: "getUser", From: "group"},
		{Method: "POST", Path: "/api/users", Handler: "<inline>", From: "group"},
		{Method: "GET", Path: "/status", Handler: "status", From: "router-call"},
		{Method: "PUT", Path: "/things", From: "router-call"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("js routes:\n got %+v\nwant %+v", got, want)
	}
	next := "export async function GET(req: Request) {}\nexport const POST = async () => {};\nexport function helper() {}\n"
	got = routesOf(t, "app/(shop)/api/items/[id]/route.ts", "typescript", next)
	want = []Route{
		{Method: "GET", Path: "/api/items/[id]", Handler: "GET", From: "file-convention"},
		{Method: "POST", Path: "/api/items/[id]", Handler: "POST", From: "file-convention"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("next app routes:\n got %+v\nwant %+v", got, want)
	}
	got = routesOf(t, "src/pages/api/users/index.ts", "typescript", "export default function handler(req, res) {}\n")
	if len(got) != 1 || got[0].Path != "/api/users" {
		t.Errorf("next pages api: %+v", got)
	}
}

func TestRouteHelpers(t *testing.T) {
	for _, c := range []struct{ in, m, p string }{
		{"GET /a", "GET", "/a"}, {"/a b", "", "/a b"}, {"/a", "", "/a"},
	} {
		if m, p := splitPattern(c.in); m != c.m || p != c.p {
			t.Errorf("splitPattern(%q) = %q, %q", c.in, m, p)
		}
	}
	for in, want := range map[[2]string]string{{"", "/x"}: "/x", {"/api/", "/x"}: "/api/x", {"/api", "/"}: "/api", {"/api", ""}: "/api"} {
		if got := joinRoute(in[0], in[1]); got != want {
			t.Errorf("joinRoute(%q, %q) = %q", in[0], in[1], got)
		}
	}
	for rel, want := range map[string]string{"app/route.ts": "/", "src/app/a/route.js": "/a", "pages/api/x.ts": "/api/x", "lib/route.ts": "", "app/page.tsx": ""} {
		if got := nextRoute(rel); got != want {
			t.Errorf("nextRoute(%s) = %q, want %q", rel, got, want)
		}
	}
}
