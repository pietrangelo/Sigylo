import { describe, expect, it } from 'vitest';
import { isCommonPassword } from '../src/lib/passwords';

describe('passwords for a new account', () => {
  it('lets through what a stranger would not try first', () => {
    for (const password of ['una password lunga e mia', 'cavallo-corretto-batteria', 'xK9#vQ2m', 'Tr0ub4dor&3', 'ho visto 3 gatti', 'marcolino va al mare']) {
      expect(isCommonPassword(password, 'marco'), password).toBe(false);
    }
  });

  it('refuses the ones tried first, however they are dressed up', () => {
    for (const password of ['password', 'Password1!', 'passw0rd', 'football', 'Juventus1897', 'iloveyou', 'qwertyuiop', 'qwerty123', '1q2w3e4r', 'benvenuto2026', '!!welcome!!']) {
      expect(isCommonPassword(password, 'ada'), password).toBe(true);
    }
  });

  it('refuses dates, numbers, runs and repeats', () => {
    for (const password of ['12345678', '19900101', '3331234567', 'aaaaaaaa', 'abcabcabc', 'abcdefgh', 'passwordpassword', '!!!!!!!!', '🔑🔑🔑🔑🔑🔑🔑🔑']) {
      expect(isCommonPassword(password, 'ada'), password).toBe(true);
    }
  });

  it('refuses the account name, with or without a number', () => {
    expect(isCommonPassword('Élodie.B', 'élodie.b')).toBe(true);
    expect(isCommonPassword('mariorossi85', 'MarioRossi')).toBe(true);
    expect(isCommonPassword('mariorossi85', 'mario85rossi')).toBe(false);
  });
});
