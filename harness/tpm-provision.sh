#!/usr/bin/env bash
# Manufacture a TPM 2.0 state whose identity comes from identity.env: an RSA
# and an ECC EK with EK certificates in NV, issued by a local CA, carrying the
# manufacturer, model and firmware version the identity names.
#
#   tpm-provision.sh TPMSTATE_DIR CA_DIR VMID
#
#   TPM_MANUFACTURER  vendor ID, up to 4 characters (e.g. AMD, INTC, IFX, NTC)
#   TPM_MODEL         model string in the EK certificate (default: TPM_VENDOR)
#   TPM_FIRMWARE      a.b.c.d, 16-bit parts (TPM_PT_FIRMWARE_VERSION_1/2)
#   TPM_EK_CA         subject CN of the CA that issues the EK certificates
#
# swtpm_setup asks the freshly made TPM for its manufacturer and version and
# passes those (libtpms' own: IBM, swtpm) to the certificate tool, so the tool
# is a wrapper that substitutes the identity's values before calling
# swtpm_localca. The CA's key and certificate live in CA_DIR and are made on
# first use, so every TPM of one identity chains to the same issuer.
# QEMU presents the same manufacturer, vendor string and firmware in
# TPM2_GetCapability (PANOPT_TPM_PROPS, set by t1-qemu.sh from the same
# knobs; patches/qemu tpm_emulator.c): libtpms itself always reports IBM.
set -euo pipefail
STATE_DIR="$1"
CA_DIR="$2"
VMID="$3"
MANUFACTURER="${TPM_MANUFACTURER:-}"
MODEL="${TPM_MODEL:-${TPM_VENDOR:-}}"
FIRMWARE="${TPM_FIRMWARE:-}"
EK_CA="${TPM_EK_CA:-}"
if [[ -z "$MANUFACTURER" || -z "$MODEL" || -z "$FIRMWARE" || -z "$EK_CA" ]]; then
  echo "tpm-provision.sh needs TPM_MANUFACTURER, TPM_MODEL (or TPM_VENDOR), TPM_FIRMWARE and TPM_EK_CA" >&2
  exit 2
fi

# Manufacturer: 4 ASCII bytes, NUL-padded, as the 32-bit ID the TPM reports.
if (( ${#MANUFACTURER} > 4 )); then
  echo "TPM_MANUFACTURER is at most 4 characters" >&2
  exit 2
fi
MANUFACTURER_ID=""
for (( i = 0; i < 4; i++ )); do
  if (( i < ${#MANUFACTURER} )); then
    MANUFACTURER_ID+=$(printf '%02X' "'${MANUFACTURER:i:1}")
  else
    MANUFACTURER_ID+="00"
  fi
done
# Firmware a.b.c.d: TPM_PT_FIRMWARE_VERSION_1 = a.b, _2 = c.d (16 bits each).
# The EK certificate's tpmVersion carries version 1, as real ones do.
IFS=. read -r FW_A FW_B FW_C FW_D <<< "$FIRMWARE"
for part in "$FW_A" "$FW_B" "$FW_C" "$FW_D"; do
  if [[ ! "$part" =~ ^[0-9]+$ ]] || (( part > 65535 )); then
    echo "TPM_FIRMWARE must be a.b.c.d with each part 0-65535 (got '$FIRMWARE')" >&2
    exit 2
  fi
done
FIRMWARE_ID=$(printf '%04X%04X' "$FW_A" "$FW_B")

mkdir -p "$STATE_DIR" "$CA_DIR"
if [[ ! -f "$CA_DIR/issuercert.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 7300 -subj "/CN=$EK_CA" \
    -keyout "$CA_DIR/signkey.pem" -out "$CA_DIR/issuercert.pem" 2>/dev/null
  echo 1 > "$CA_DIR/certserial"
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cat > "$WORK/swtpm-localca.conf" <<EOF
statedir = $CA_DIR
signingkey = $CA_DIR/signkey.pem
issuercert = $CA_DIR/issuercert.pem
certserial = $CA_DIR/certserial
EOF
: > "$WORK/swtpm-localca.options"
MODEL_Q=$(printf '%q' "$MODEL")
cat > "$WORK/certs-tool" <<EOF
#!/usr/bin/env bash
# swtpm_localca with the identity's manufacturer, model and version
ARGS=()
while (( \$# > 0 )); do
  case "\$1" in
    --tpm-manufacturer) ARGS+=("\$1" "id:$MANUFACTURER_ID"); shift 2 ;;
    --tpm-model)        ARGS+=("\$1" $MODEL_Q); shift 2 ;;
    --tpm-version)      ARGS+=("\$1" "id:$FIRMWARE_ID"); shift 2 ;;
    *)                  ARGS+=("\$1"); shift ;;
  esac
done
exec /usr/bin/swtpm_localca "\${ARGS[@]}"
EOF
chmod +x "$WORK/certs-tool"
cat > "$WORK/swtpm_setup.conf" <<EOF
create_certs_tool = $WORK/certs-tool
create_certs_tool_config = $WORK/swtpm-localca.conf
create_certs_tool_options = $WORK/swtpm-localca.options
active_pcr_banks = sha256
EOF
swtpm_setup --tpm2 --tpmstate "$STATE_DIR" --config "$WORK/swtpm_setup.conf" \
  --create-ek-cert --vmid "$VMID" --overwrite --write-ek-cert-files "$STATE_DIR"
