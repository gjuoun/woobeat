import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	"yaml-load": feature({
		status: "live",
		does: "YAML config loader parses a config file once and rejects .conf files",
		entry: "internal/config/load.go",
		expect: "go test ./internal/config -run 'TestLoadFile_yaml|TestLoadFile_rejectsConf' → ok",
	}),
	constructors: feature({
		status: "live",
		does: "typed config constructors validate MTU bounds and parse typed values",
		entry: "internal/config/types.go",
		expect: "go test ./internal/config -run 'TestParseYAMLServerHappy|TestNewMTUBounds' → ok",
	}),
	"command-secrets": feature({
		status: "live",
		does: "config !command secrets inject keys by running an allowlisted command with a timeout",
		entry: "internal/config/yaml.go",
		api: "!command",
		expect: "go test ./internal/config -run 'TestParseYAMLCommandInjectsKey|TestParseYAMLCommandOffWhitelist|TestParseYAMLCommandTimeout' → ok",
	}),
	aliases: feature({
		status: "live",
		does: "config YAML accepts allowed-IP aliases such as localhost and mixed lists",
		entry: "internal/config/yaml.go",
		expect: "go test ./internal/config -run 'TestAllowedIPsAliasMixed|TestAllowedIPsAliasLocalhost' → ok",
	}),
	examples: feature({
		status: "live",
		does: "shipped example configs parse, including the server coordinator block",
		entry: "configs/server.yaml.example",
		expect: "go test ./internal/config -run 'TestServerExampleCoordBlockParses|TestCoordinatorExampleParses' → ok",
	}),
};
