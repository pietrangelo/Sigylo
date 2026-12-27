// Passwords nobody should choose for a new account: the ones a stranger who
// knows the name tries first. Checked on this device only, when the account is
// made. Never at sign-in, which would lock out whoever already has one.

/** Words the best-known passwords are made of, alone or with something after them. */
const COMMON = new Set(
  (
    'password passw0rd p4ssword p4ssw0rd parola passwort motdepasse contrasena contraseña contrasenia kennwort secret segreto geheim ' +
    'qwerty qwertyuiop qwertz qwertzuiop azerty azertyuiop asdfgh asdfghjkl zxcvbn zxcvbnm qazwsx qazwsxedc qwer asdf ' +
    'letmein welcome benvenuto bienvenue bienvenido willkommen admin administrator administrador root user test guest login changeme default master ' +
    'iloveyou tiamo teamo jetaime ichliebedich amore amoremio princess principessa princesa sunshine shadow monkey dragon ' +
    'football calcio futbol fussball baseball basketball soccer hockey juventus inter milan napoli roma barcelona realmadrid liverpool arsenal chelsea ' +
    'superman batman spiderman pokemon naruto starwars minecraft fortnite computer internet samsung google facebook instagram whatsapp ' +
    'michael jordan jennifer jessica ashley daniel andrea francesco alessandro giuseppe giovanni antonio marco matteo nicolas thomas alexander ' +
    'charlie freedom whatever trustno michelle summer winter estate inverno spring autumn hello ciao ciaociao bonjour hallo hola buongiorno ' +
    'cookie chocolate cioccolato butterfly flower computer killer hunter ranger buster tigger ginger pepper cheese banana mustang harley maggie sigylo'
  ).split(' '),
);

const ROWS = ['abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'qwertzuiop', 'azertyuiop', '1q2w3e4r5t6y7u8i9o0p', '1qaz2wsx3edc4rfv5tgb6yhn'];

/** Whether a stranger would find this password among the first tries. */
export function isCommonPassword(password: string, username: string): boolean {
  const text = password.normalize('NFC').toLowerCase().trim();
  // A date, a phone number, a PIN written twice.
  if (/^\d+$/.test(text)) return true;
  // "aaaaaaaa", "abcabcabc", "passpass".
  const repeated = /^(.+?)\1+$/u.exec(text)?.[1];
  if (repeated !== undefined && ([...repeated].length <= 3 || COMMON.has(repeated))) return true;
  // What is left without the digits and signs people add around a word.
  const word = text.replace(/^[^\p{L}]+|[^\p{L}]+$/gu, '');
  if (word === '' || COMMON.has(word)) return true;
  if (ROWS.some((row) => row.includes(text) || row.includes(word))) return true;
  const name = username.normalize('NFC').trim().toLowerCase();
  return name !== '' && (text === name || word === name.replace(/^[^\p{L}]+|[^\p{L}]+$/gu, ''));
}
