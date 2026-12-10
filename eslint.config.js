import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: ['dist/**/*', 'node_modules/**/*', 'fastapi_service/**/*'],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];
