/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./crates/adapters/http/templates/**/*.html",
    "./crates/adapters/http/assets/app.js",
  ],
  theme: {
    extend: {},
  },
  plugins: [],
};
