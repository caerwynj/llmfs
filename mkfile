<../inferno64/mkconfig

TARG=llmfs

OFILES=\
	llmfs.$O\
	llama_engine.$O\

HFILES=\
	../inferno64/include/styxserver.h\
	llama_engine.h\

LIBS=styx 9 math

BIN=$ROOT/$OBJDIR/bin

<../inferno64/mkfiles/mkfile-$SYSTARG-$OBJTYPE

<../inferno64/mkfiles/mkone-$SHELLTYPE

LLAMA_DIR=../llama.cpp
LLAMA_BIN=$LLAMA_DIR/build/bin

CFLAGS=$CFLAGS -I../inferno64/include -I../inferno64 -I. -I$LLAMA_DIR/include -I$LLAMA_DIR/ggml/include
CXXFLAGS=-O2 -std=c++17 -I. -I$LLAMA_DIR/include -I$LLAMA_DIR/ggml/include -I$LLAMA_DIR/common -I$LLAMA_DIR/vendor
SYSLIBS=$SYSLIBS -L$LLAMA_BIN -Wl,-rpath,/home/caerwyn/llama.cpp/build/bin -lllama-common -lllama -lggml -lggml-base -lggml-cpu -lstdc++ -lpthread

llama_engine.$O: llama_engine.cpp llama_engine.h
	c++ -c $CXXFLAGS llama_engine.cpp -o llama_engine.$O
