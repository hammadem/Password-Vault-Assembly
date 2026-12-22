.PHONY: all test run clean
all: assembly/vault.bin

assembly/vault.o: assembly/vault.asm
	as --32 -o $@ $<

assembly/vault.bin: assembly/vault.o
	ld -m elf_i386 -Ttext 0x1000 --oformat binary -o $@ $<

test: all
	python -m unittest discover -s tests -v

run: all
	python backend/server.py

clean:
	rm -f assembly/vault.o assembly/vault.bin
