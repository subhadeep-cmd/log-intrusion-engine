CC = gcc
CC = gcc
MYSQL_INCLUDE = "C:/Program Files/MySQL/MySQL Server 8.0/include"
MYSQL_LIB = "C:/Program Files/MySQL/MySQL Server 8.0/lib"
DLL_FILE = C:\Program Files\MySQL\MySQL Server 8.0\lib\libmysql.dll

CFLAGS = -Wall -Wextra -Iinclude -I$(MYSQL_INCLUDE)
LDFLAGS = -L$(MYSQL_LIB) -lmysql

SRCS = src/main.c src/parser.c src/db.c src/exporter.c
TARGET = bin\intrusion_engine.exe
DLL_DST = bin\libmysql.dll
SAMPLE_LOG = data\sample\sample_access.log

.PHONY: all run clean dirs

all: dirs $(TARGET) $(DLL_DST)

dirs:
	if not exist "bin" mkdir "bin"
	if not exist "output" mkdir "output"

$(TARGET): $(SRCS) include/engine.h
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o $(TARGET)

$(DLL_DST):
	copy /y "$(DLL_FILE)" "$(DLL_DST)"

run: all
	$(TARGET) --reset $(SAMPLE_LOG)

clean:
	if exist "bin" rmdir /s /q "bin"
	if exist "output" rmdir /s /q "output"

