import security from 'eslint-plugin-security';

const names = ['window', 'document', 'location', 'URL', 'URLSearchParams', 'fetch', 'console', 'navigator',
  'globalThis', 'Buffer', 'process', 'setTimeout', 'setInterval', 'clearTimeout', 'crypto', 'TextEncoder',
  'require', 'module', 'exports', '__dirname', '__filename'];

export default [{
  files: ['**/*.{js,jsx,mjs,cjs}'],
  languageOptions: { ecmaVersion: 'latest', sourceType: 'module', parserOptions: { ecmaFeatures: { jsx: true } },
    globals: Object.fromEntries(names.map(name => [name, 'readonly'])) },
  plugins: { security },
  rules: {
    'no-undef': 'error',
    'no-unreachable': 'error',
    'no-dupe-keys': 'error',
    'no-unused-vars': 'warn',
    'security/detect-non-literal-fs-filename': 'warn',
    'security/detect-unsafe-regex': 'warn',
    'security/detect-eval-with-expression': 'warn',
  },
}, {
  files: ['**/*.cjs'],
  languageOptions: { sourceType: 'commonjs' },
}];
