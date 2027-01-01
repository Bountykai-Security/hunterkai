// String and template escapes are decoded in constants and literal parts.
const s1 = "line\nbreak\ttab \"quoted\" \x41B\u{43}";
const s2 = 'it\'s \\ backslash';
const s3 = `tick \` and \${not} ${s1}`;
const s4 = "surrogates \uD83D\uDE00 lone \uD83D";
const s5 = "line \
continued";
