# Makefile for LTDE on Windows (run with GNU make, e.g. from Git Bash). Without make, use build.bat / run.bat.
# Needs: JDK 17+, MPJ Express with MPJ_HOME set.

CP   = $(MPJ_HOME)/lib/mpj.jar;lib/flatlaf-3.5.4.jar
JAR  = dist/LTDE.jar
NP  ?= 4

.PHONY: build run cluster exe clean

build: $(JAR)

$(JAR): src/ltde/*.java
	mkdir -p out dist
	javac -encoding UTF-8 -cp "$(CP)" -d out src/ltde/*.java
	cd out && jar xf ../lib/flatlaf-3.5.4.jar com
	jar --create --file $(JAR) -C out .

run: $(JAR)            ## one computer, NP processes:  make run NP=4
	cmd //c "$(MPJ_HOME)\bin\mpjrun.bat -np $(NP) -dev multicore -cp $(JAR) ltde.Main"

cluster: $(JAR)        ## several computers listed in machines.txt:  make cluster NP=3
	cmd //c "$(MPJ_HOME)\bin\mpjrun.bat -np $(NP) -dev niodev -machinesfile machines.txt -cp $(JAR) ltde.Main"

exe:                   ## LTDE.exe launcher + zip
	cmd //c package-exe.bat

clean:
	rm -rf out dist build
