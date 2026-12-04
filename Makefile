BIN  := agm
PREFIX ?= $(HOME)/.local

SKILLS ?= $(HOME)/.agents/skills

.PHONY: build test vet fmt install install-skill uninstall clean

build:
	go build -o $(BIN) .

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

install: build
	install -d $(PREFIX)/bin
	install -m 0755 $(BIN) $(PREFIX)/bin/$(BIN)
	$(PREFIX)/bin/$(BIN) __install-expiry
	@echo "installed $(PREFIX)/bin/$(BIN)"

install-skill:
	install -d $(SKILLS)/agm
	install -m 0644 skills/agm/SKILL.md $(SKILLS)/agm/SKILL.md
	@echo "installed $(SKILLS)/agm/SKILL.md"

uninstall:
	rm -f $(PREFIX)/bin/$(BIN)

clean:
	rm -f $(BIN)