import matplotlib.pyplot as plt

# Computation cost values (in milliseconds)
protocols = {
    "ECC + Signcryption": 8.5,
    "PUF-based (2024)": 17.0,
    "RSA-2048 Based": 48.0,
    "AES-only Scheme": 1.2,
    "HCC / HCFAIUN": 35.0
}

# Plot
plt.figure(figsize=(10,6))
names = list(protocols.keys())
values = list(protocols.values())

plt.bar(names, values)
plt.xticks(rotation=20, ha='right')
plt.ylabel("Computation Cost (ms)")
plt.title("Computation Cost Comparison Across Protocols")

plt.tight_layout()
plt.savefig("computation_cost_comparison.png")
plt.show()
