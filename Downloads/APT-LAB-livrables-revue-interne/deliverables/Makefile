TEX_ENGINE ?= tectonic

.PHONY: report clean

report:
	$(TEX_ENGINE) docs/rapport_final.tex --outdir build --reruns 3 --keep-logs
	cp build/rapport_final.pdf docs/rapport_final.pdf

clean:
	rm -f build/rapport_final.pdf build/rapport_final.log docs/rapport_final.pdf
