CFLAGS = -std=c99 -Wall -Wextra -Wpedantic

SRC_DIR = src
TEST_DIR = tests
OBJ_DIR = build

SHA256_OBJ = $(OBJ_DIR)/sha256.o
MERKLE_OBJ = $(OBJ_DIR)/merkle.o

TEST_SHA256 = $(OBJ_DIR)/test_sha256
TEST_MERKLE = $(OBJ_DIR)/test_merkle

.PHONY: all test clean

all: $(SHA256_OBJ) $(MERKLE_OBJ)

test: $(TEST_SHA256) $(TEST_MERKLE)
	@echo "=== Running SHA-256 tests ==="
	@./$(TEST_SHA256)
	@echo ""
	@echo "=== Running Merkle tests ==="
	@./$(TEST_MERKLE)

$(OBJ_DIR):
	@mkdir -p $(OBJ_DIR)

$(SHA256_OBJ): $(SRC_DIR)/sha256.c $(SRC_DIR)/sha256.h | $(OBJ_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(MERKLE_OBJ): $(SRC_DIR)/merkle.c $(SRC_DIR)/merkle.h $(SRC_DIR)/sha256.h | $(OBJ_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(TEST_SHA256): $(TEST_DIR)/test_sha256.c $(SHA256_OBJ) | $(OBJ_DIR)
	$(CC) $(CFLAGS) -o $@ $< $(SHA256_OBJ)

$(TEST_MERKLE): $(TEST_DIR)/test_merkle.c $(MERKLE_OBJ) $(SHA256_OBJ) | $(OBJ_DIR)
	$(CC) $(CFLAGS) -o $@ $< $(MERKLE_OBJ) $(SHA256_OBJ)

clean:
	rm -rf $(OBJ_DIR)

# Sanitizer build
sanitizer: CFLAGS += -g -fsanitize=address,undefined
sanitizer: clean test