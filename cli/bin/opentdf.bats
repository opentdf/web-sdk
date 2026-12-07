#!/usr/bin/env bats

@test "requires some arguments" {
  run $BATS_TEST_DIRNAME/opentdf.mjs
  echo "$output"
  [[ $output == *"Not enough"* ]]
}

# `encrypt` validates in stages: flags, then oidcEndpoint, then the input file,
# then auth. Each of the next few tests pins one stage by checking that the
# later stages have not run yet -- the assertion on what is *absent* is the one
# that keeps the ordering from drifting back.

@test "rejects an unknown integrity algorithm before anything else" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --segmentIntegrityAlgorithm bogus encrypt noone
  echo "$output"
  [[ $output == *"Invalid values"* ]]
  [[ $output == *"bogus"* ]]
  [[ $output != *"noone"* ]]
}

@test "rejects a GMAC root signature before touching the file" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --rootIntegrityAlgorithm gmac encrypt noone
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"unsupported root integrity algorithm"* ]]
  [[ $output != *"noone"* ]]
}

@test "requires an oidcEndpoint before opening the input file" {
  run $BATS_TEST_DIRNAME/opentdf.mjs encrypt noone
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"oidcEndpoint must be specified"* ]]
  [[ $output != *"not accessible"* ]]
}

@test "fails on an unreadable input file" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --kasEndpoint "https://example.com" --oidcEndpoint "http://invalid" --concurrencyLimit 1 --auth "b:c" encrypt noone
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"File is not accessible [noone]: ENOENT"* ]]
}

@test "explains why an input file is rejected" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --kasEndpoint "https://example.com" --oidcEndpoint "http://invalid" --auth "b:c" encrypt "$BATS_TEST_TMPDIR"
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"File is not accessible [$BATS_TEST_TMPDIR]: not a regular file"* ]]
}

@test "accepts a UTF-8 BOM in an assertions file" {
  printf '\357\273\277[]' > "$BATS_TEST_TMPDIR/assertions.json"
  echo "hello" > "$BATS_TEST_TMPDIR/plain.txt"
  run $BATS_TEST_DIRNAME/opentdf.mjs --oidcEndpoint "http://invalid" --assertions "$BATS_TEST_TMPDIR/assertions.json" encrypt "$BATS_TEST_TMPDIR/plain.txt"
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"Auth expects clientId and clientSecret"* ]]
}

@test "accepts a UTF-8 BOM in an assertion verification keys file" {
  printf '\357\273\277{"Keys":{}}' > "$BATS_TEST_TMPDIR/keys.json"
  echo "x" > "$BATS_TEST_TMPDIR/input.tdf"
  run $BATS_TEST_DIRNAME/opentdf.mjs --assertionVerificationKeys "$BATS_TEST_TMPDIR/keys.json" inspect "$BATS_TEST_TMPDIR/input.tdf"
  echo "$output"
  [[ $output == *"unsupported format; prefix not recognized"* ]]
  [[ $output != *"Failed to open/parse assertion verification keys"* ]]
}

# Integrity algorithms are accepted in any casing but must reach the manifest
# uppercase, since readers match the spec's spelling exactly. This runs against a
# closed local port, so it gets as far as the create options and then fails to
# reach the KAS -- hence no $status assertion.
@test "normalizes integrity algorithm casing" {
  echo "hello" > "$BATS_TEST_TMPDIR/plain.txt"
  run $BATS_TEST_DIRNAME/opentdf.mjs --kasEndpoint "http://localhost:9999" --oidcEndpoint "http://localhost:9999" --concurrencyLimit 1 --auth "b:c" --log-level debug --output "$BATS_TEST_TMPDIR/out.tdf" --segmentIntegrityAlgorithm gmac --rootIntegrityAlgorithm HS256 encrypt "$BATS_TEST_TMPDIR/plain.txt"
  echo "$output"
  [[ $output != *"Invalid values"* ]]
  [[ $output == *"\"rootIntegrityAlgorithm\":\"HS256\""* ]]
  [[ $output == *"\"segmentIntegrityAlgorithm\":\"GMAC\""* ]]
}

@test "fails with missing file arguments" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --kasEndpoint "https://example.com" --oidcEndpoint "http://invalid" --concurrencyLimit 1 --auth "b:c" encrypt
  [ "$status" -eq 1 ]
  echo "$output"
  [[ $output == *"Must specify file or pipe"* ]]
}

@test "rejects a bad plaintext range before anything else" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --offset=1.5 decrypt noone
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"--offset must be a non-negative integer"* ]]
  [[ $output != *"oidcEndpoint"* ]]
  [[ $output != *"noone"* ]]
}

@test "decrypt fails on an unreadable input file" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --kasEndpoint "https://example.com" --oidcEndpoint "http://invalid" --concurrencyLimit 1 --auth "b:c" --offset 10 --length 5 decrypt noone
  echo "$output"
  [ "$status" -eq 1 ]
  [[ $output == *"File is not accessible [noone]"* ]]
}

@test "version command" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --version
  [ "$status" -eq 0 ]
  echo "$output"
  [[ $output == *"@opentdf/sdk\":\""* ]]
  [[ $output == *"tdfSpecVersion\":\""* ]]
  [[ $output == *"\"session-key-mlkem\""* ]]
  [[ $output == *"\"session-encryption-mechanism-default-mlkem\""* ]]
  [[ $output == *"\"session-key-rsa4096\""* ]]
}

@test "does not hardcode a default for --session-encryption-mechanism" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --help
  [ "$status" -eq 0 ]
  block=$(printf '%s\n' "$output" | awk '/--session-encryption-mechanism/{flag=1} flag && /^ *--/ && !/--session-encryption-mechanism/{exit} flag{print}')
  echo "$block"
  [[ $block == *"--session-encryption-mechanism"* ]]
  [[ $block == *"mlkem:1024"* ]]
  [[ $block == *"rsa:4096"* ]]
  [[ $block != *"[default:"* ]]
}

@test "deprecated --rewrapKeyType emits deprecation warning on stderr" {
  stderr_file="$BATS_TEST_TMPDIR/stderr.txt"
  stdout_file="$BATS_TEST_TMPDIR/stdout.txt"
  run bash -c '"$1" --kasEndpoint "https://example.com" --oidcEndpoint "http://invalid" --concurrencyLimit 1 --auth "b:c" --rewrapKeyType rsa:4096 decrypt noone >"$2" 2>"$3"' _ "$BATS_TEST_DIRNAME/opentdf.mjs" "$stdout_file" "$stderr_file"
  [ "$status" -eq 1 ]
  stderr_output=$(cat "$stderr_file")
  stdout_output=$(cat "$stdout_file")
  echo "stderr: $stderr_output"
  [[ $stderr_output == *"deprecated"* ]]
  [[ $stderr_output == *"--session-encryption-mechanism"* ]]
  [[ $stderr_output == *"File is not accessible [noone]"* ]]
  [[ -z "$stdout_output" ]]
}

@test "deprecated --rewrap-encapsulation-algorithm emits deprecation warning on stderr" {
  stderr_file="$BATS_TEST_TMPDIR/stderr.txt"
  stdout_file="$BATS_TEST_TMPDIR/stdout.txt"
  run bash -c '"$1" --kasEndpoint "https://example.com" --oidcEndpoint "http://invalid" --concurrencyLimit 1 --auth "b:c" --rewrap-encapsulation-algorithm rsa:4096 decrypt noone >"$2" 2>"$3"' _ "$BATS_TEST_DIRNAME/opentdf.mjs" "$stdout_file" "$stderr_file"
  [ "$status" -eq 1 ]
  stderr_output=$(cat "$stderr_file")
  stdout_output=$(cat "$stdout_file")
  echo "stderr: $stderr_output"
  [[ $stderr_output == *"deprecated"* ]]
  [[ $stderr_output == *"--session-encryption-mechanism"* ]]
  [[ $stderr_output == *"File is not accessible [noone]"* ]]
  [[ -z "$stdout_output" ]]
}

@test "rejects conflicting --session-encryption-mechanism and --rewrapKeyType" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --session-encryption-mechanism mlkem:1024 --rewrapKeyType rsa:2048 decrypt noone
  [ "$status" -eq 1 ]
  echo "$output"
  [[ $output == *"mutually exclusive"* ]]
  [[ $output != *"noone"* ]]
}

@test "rejects conflicting --session-encryption-mechanism and --rewrap-encapsulation-algorithm" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --session-encryption-mechanism mlkem:1024 --rewrap-encapsulation-algorithm rsa:2048 decrypt noone
  [ "$status" -eq 1 ]
  echo "$output"
  [[ $output == *"mutually exclusive"* ]]
  [[ $output != *"noone"* ]]
}

@test "rejects conflicting --rewrapKeyType and --rewrap-encapsulation-algorithm" {
  run $BATS_TEST_DIRNAME/opentdf.mjs --rewrapKeyType rsa:2048 --rewrap-encapsulation-algorithm rsa:4096 decrypt noone
  [ "$status" -eq 1 ]
  echo "$output"
  [[ $output == *"Conflicting flags"* ]]
  [[ $output != *"noone"* ]]
}
