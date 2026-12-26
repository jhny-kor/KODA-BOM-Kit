package hostcontext

import (
	"path"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

func declaredTLSConfig(commands []string, executable string) *model.TLSConfiguration {
	if len(commands) != 1 {
		return nil
	}
	fields := literalExecWords(commands[0])
	if len(fields) == 0 {
		return nil
	}
	return selectTLSConfig(fields[1:], executable)
}

func runtimeTLSConfig(raw, executable string) *model.TLSConfiguration {
	// Require actual argument boundaries. A rewritten process title is not argv.
	args := strings.Split(strings.TrimSuffix(raw, "\x00"), "\x00")
	if len(args) < 2 {
		return nil
	}
	return selectTLSConfig(args[1:], executable)
}

func selectTLSConfig(args []string, executable string) *model.TLSConfiguration {
	var consumer, short string
	switch path.Base(executable) {
	case "nginx", "nginx-debug":
		consumer, short = "nginx", "-c"
	case "httpd", "apache2", "httpd.worker", "httpd.event", "httpd.prefork":
		consumer, short = "apache", "-f"
	default:
		return nil
	}
	var result *model.TLSConfiguration
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == short:
			if result != nil || i+1 == len(args) {
				return nil
			}
			i++
			config := args[i]
			if !safeExecutable.MatchString(config) || path.Clean(config) != config {
				return nil
			}
			result = &model.TLSConfiguration{Consumer: consumer, Path: strings.TrimPrefix(config, "/")}
		case consumer == "nginx" && arg == "-q",
			consumer == "apache" && strings.HasPrefix(arg, "-D") && len(arg) > 2:
			continue
		case consumer == "nginx" && (arg == "-g" || arg == "-p" || arg == "-e"),
			consumer == "apache" && (arg == "-D" || arg == "-d" || arg == "-E"):
			i++
			if i >= len(args) || strings.HasPrefix(args[i], "-") {
				return nil
			}
		default:
			return nil
		}
	}
	return result
}

// literalExecWords handles the simple, quoted unit syntax used for literal
// arguments. More involved systemd syntax cannot establish this binding.
func literalExecWords(line string) []string {
	var words []string
	var word strings.Builder
	var quote rune
	for _, r := range line {
		switch {
		case r == '\\', r == '\r', r == '\n', r == 0:
			return nil
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t':
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
		default:
			word.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil
	}
	if word.Len() > 0 {
		words = append(words, word.String())
	}
	return words
}
