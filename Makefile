LZMA_LIBDIR := $(shell pkg-config --variable=libdir liblzma)

CFLAGS   ?= -std=c17 -O2 -Wall -Wextra -Wpedantic
CFLAGS   += -pthread
CPPFLAGS += $(shell pkg-config --cflags liblzma) -DLZMA_API_STATIC
LDFLAGS  += -pthread
LDLIBS   += $(LZMA_LIBDIR)/liblzma.a $(filter-out -llzma,$(shell pkg-config --static --libs liblzma)) -lm

SRC_DIR   := src
BUILD_DIR := build
TARGET    := $(BUILD_DIR)/packguard
MODELS    := $(patsubst models/%,$(BUILD_DIR)/%,$(wildcard models/*.model))

SRCS := $(wildcard $(SRC_DIR)/*.c)
OBJS := $(SRCS:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)
DEPS := $(OBJS:.o=.d)

.PHONY: all clean

all: $(TARGET) $(MODELS)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/%.model: models/%.model | $(BUILD_DIR)
	cp $< $@

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD_DIR):
	mkdir -p $@

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
