from flask import Flask, request, render_template_string
import ipaddress
import re

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Hex IP Validator</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 600px; margin: 60px auto; padding: 0 20px; }
        h1 { color: #333; }
        input[type=text] { width: 100%; padding: 10px; font-size: 16px; box-sizing: border-box; }
        button { margin-top: 10px; padding: 10px 24px; font-size: 16px; cursor: pointer; }
        .result { margin-top: 20px; padding: 16px; border-radius: 6px; font-size: 18px; white-space: pre-line; }
        .ipv4 { background: #d4edda; color: #155724; }
        .ipv6 { background: #cce5ff; color: #004085; }
        .invalid { background: #f8d7da; color: #721c24; }
    </style>
</head>
<body>
    <h1>Hex to IP Validator</h1>
    <form method="post">
        <label for="hex">Enter hexadecimal string:</label><br><br>
        <textarea id="hex" name="hex" rows="3" placeholder="e.g. C0A80001 or 02 02 02 02 08 00 45 00 ..." style="width:100%;padding:10px;font-size:16px;box-sizing:border-box;">{{ hex_input }}</textarea>
        <button type="submit">Validate</button>
    </form>
    {% if cleaned %}
    <div style="margin-top:14px;padding:12px;background:#f5f5f5;border-radius:6px;word-break:break-all;">
        <strong>Cleaned hex ({{ cleaned|length }} chars):</strong><br>{{ cleaned }}
    </div>
    {% endif %}
    {% if result %}
    <div class="result {{ result_class }}">{{ result }}</div>
    {% endif %}
</body>
</html>
"""



def clean_hex(raw):
    """Strip everything that isn't a hex digit."""
    return re.sub(r'[^0-9a-fA-F]', '', raw)


def hex_to_ip(hex_str):
    """Convert a hex string to an IP address and determine if it's IPv4 or IPv6."""
    hex_str = clean_hex(hex_str)

    if not hex_str:
        return None, hex_str, "Invalid: no hex characters found in input."

    if len(hex_str) == 8:
        # Raw IPv4: 4 bytes = 8 hex chars
        octets = [int(hex_str[i:i+2], 16) for i in range(0, 8, 2)]
        addr_str = ".".join(str(o) for o in octets)
        try:
            ipaddress.IPv4Address(addr_str)
            return "IPv4", hex_str, f"Valid IPv4 address: {addr_str}"
        except ipaddress.AddressValueError:
            return None, hex_str, f"Invalid IPv4 address: {addr_str}"

    elif len(hex_str) == 32:
        # Raw IPv6: 16 bytes = 32 hex chars
        groups = [hex_str[i:i+4] for i in range(0, 32, 4)]
        addr_str = ":".join(groups)
        try:
            ipaddress.IPv6Address(addr_str)
            return "IPv6", hex_str, f"Valid IPv6 address: {ipaddress.IPv6Address(addr_str)}"
        except ipaddress.AddressValueError:
            return None, hex_str, f"Invalid IPv6 address: {addr_str}"

    elif len(hex_str) >= 28 * 2:
        # Likely an Ethernet frame — parse it
        # Bytes 0-5: Dst MAC, 6-11: Src MAC, 12-13: EtherType
        dst_mac = ":".join(hex_str[i:i+2] for i in range(0, 12, 2))
        src_mac = ":".join(hex_str[i:i+2] for i in range(12, 24, 2))
        ethertype = hex_str[24:28].upper()

        if ethertype == "0800":
            # IPv4 — source IP at bytes 26-29, dest IP at bytes 30-33
            if len(hex_str) < 68:
                return None, hex_str, "Packet too short for a valid IPv4 header."
            src_hex = hex_str[52:60]  # bytes 26-29
            dst_hex = hex_str[60:68]  # bytes 30-33
            src_ip = ".".join(str(int(src_hex[i:i+2], 16)) for i in range(0, 8, 2))
            dst_ip = ".".join(str(int(dst_hex[i:i+2], 16)) for i in range(0, 8, 2))
            return "IPv4", hex_str, (
                f"Ethernet Frame → IPv4 Packet\n"
                f"Src MAC: {src_mac}\n"
                f"Dst MAC: {dst_mac}\n"
                f"Source IP: {src_ip}\n"
                f"Destination IP: {dst_ip}"
            )

        elif ethertype == "86DD":
            # IPv6 — source IP at bytes 22-37, dest IP at bytes 38-53
            if len(hex_str) < 108:
                return None, hex_str, "Packet too short for a valid IPv6 header."
            src_hex = hex_str[44:76]   # bytes 22-37
            dst_hex = hex_str[76:108]  # bytes 38-53
            src_groups = ":".join(src_hex[i:i+4] for i in range(0, 32, 4))
            dst_groups = ":".join(dst_hex[i:i+4] for i in range(0, 32, 4))
            src_ip = str(ipaddress.IPv6Address(src_groups))
            dst_ip = str(ipaddress.IPv6Address(dst_groups))
            return "IPv6", hex_str, (
                f"Ethernet Frame → IPv6 Packet\n"
                f"Src MAC: {src_mac}\n"
                f"Dst MAC: {dst_mac}\n"
                f"Source IP: {src_ip}\n"
                f"Destination IP: {dst_ip}"
            )

        else:
            return None, hex_str, (
                f"Unrecognized EtherType: 0x{ethertype}\n"
                f"Expected 0x0800 (IPv4) or 0x86DD (IPv6)."
            )

    else:
        return None, hex_str, f"Invalid: cleaned hex is {len(hex_str)} chars. Need 8 (IPv4), 32 (IPv6), or ≥56 (Ethernet frame)."


@app.route("/", methods=["GET", "POST"])
def index():
    hex_input = ""
    result = None
    result_class = ""
    cleaned = ""

    if request.method == "POST":
        hex_input = request.form.get("hex", "")
        ip_type, cleaned, message = hex_to_ip(hex_input)
        result = message
        if ip_type == "IPv4":
            result_class = "ipv4"
        elif ip_type == "IPv6":
            result_class = "ipv6"
        else:
            result_class = "invalid"

    return render_template_string(HTML, hex_input=hex_input, result=result, result_class=result_class, cleaned=cleaned if result else "")


if __name__ == "__main__":
    app.run(debug=True)
