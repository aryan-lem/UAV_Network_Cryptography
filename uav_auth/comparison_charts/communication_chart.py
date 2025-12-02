import matplotlib.pyplot as plt

# Total communication size (bytes)
protocols = {
    "ECC + Signcryption": 337 + 716 + 582,   # = 1635 bytes
    "PUF-based (2024)": 2200,
    "RSA-2048 Based": 3800,
    "AES-only Scheme": 1024,
    "HCC / HCFAIUN": 3100
}

# Plot
plt.figure(figsize=(10,6))
names = list(protocols.keys())
values = list(protocols.values())

plt.bar(names, values)
plt.xticks(rotation=20, ha='right')
plt.ylabel("Communication Cost (bytes)")
plt.title("Communication Cost Comparison Across Protocols")

plt.tight_layout()
plt.savefig("communication_cost_comparison.png")
plt.show()
