const data = require("./index.json");
module.exports = {
  ...data,
  find(id) { return data.products.find((p) => p.id === id) || null; },
  get(id, version) {
    const product = data.products.find((p) => p.id === id);
    if (!product) return null;
    return product.versions.find((v) => v.version === String(version)) || null;
  },
};
