module github.com/TMHSDigital/spackle/cmd/spackle-desktop

go 1.26.12

require github.com/TMHSDigital/spackle v0.0.0

require golang.org/x/text v0.45.0 // indirect

require (
	github.com/BurntSushi/toml v1.6.0 // indirect
	github.com/coder/websocket v1.8.14 // indirect
	github.com/ebitengine/purego v0.11.1 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/pandatix/go-cvss v0.6.4 // indirect
	github.com/tetratelabs/wazero v1.12.0 // indirect
	github.com/wailsapp/wails/v3 v3.1.0
	go.yaml.in/yaml/v4 v4.0.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/term v0.49.0 // indirect
)

replace github.com/TMHSDigital/spackle => ../..
