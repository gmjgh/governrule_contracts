export type Lang = "uk" | "en";

const dict = {
  title: { uk: "Universitas", en: "Universitas" },
  org: { uk: "Структура", en: "Organisation" },
  proposals: { uk: "Рішення", en: "Proposals" },
  elections: { uk: "Вибори", en: "Elections" },
  verify: { uk: "Перевірка документа", en: "Verify a document" },
  chat: { uk: "Асистент", en: "Assistant" },
  connect: { uk: "Підключити гаманець", en: "Connect wallet" },
  connected: { uk: "Гаманець", en: "Wallet" },
  members: { uk: "учасників", en: "members" },
  voteFor: { uk: "За", en: "For" },
  voteAgainst: { uk: "Проти", en: "Against" },
  abstain: { uk: "Утримуюсь", en: "Abstain" },
  voteCandidate: { uk: "Голосувати", en: "Vote" },
  signHint: {
    uk: "Ви підписуєте бюлетень у своєму гаманці; транзакцію надсилає ретранслятор, тому голос безкоштовний.",
    en: "You sign the ballot in your wallet; the relayer sends the transaction, so voting is free.",
  },
  chooseFile: { uk: "Оберіть файл, щоб перевірити, чи його зареєстровано", en: "Choose a file to check whether it was registered" },
  notRegistered: { uk: "Цей документ не зареєстровано.", en: "This document is not registered." },
  registered: { uk: "Зареєстровано", en: "Registered" },
  send: { uk: "Надіслати", en: "Send" },
  ask: { uk: "Запитайте про рішення, вибори чи документи…", en: "Ask about decisions, elections or documents…" },
  approve: { uk: "Підписати в гаманці", en: "Sign in wallet" },
  needsWallet: { uk: "Спершу підключіть гаманець.", en: "Connect a wallet first." },
  state: { uk: "Стан", en: "State" },
  turnout: { uk: "Явка", en: "Turnout" },
  winner: { uk: "Переможець", en: "Winner" },
  round: { uk: "Тур", en: "Round" },
  signin: { uk: "Вхід", en: "Sign in" },
  verified: { uk: "Особу підтверджено", en: "Identity verified" },
  notVerified: { uk: "Особу не підтверджено", en: "Identity not verified" },
  proveIdentity: { uk: "Підтвердіть особу", en: "Prove who you are" },
  universitySso: { uk: "Університетський вхід", en: "University sign-in" },
  emailLink: { uk: "Надіслати посилання", en: "Email me a link" },
  checkEmail: { uk: "Перевірте пошту.", en: "Check your email." },
  linkWallet: { uk: "Прив'язати гаманець", en: "Link your wallet" },
  needTicket: { uk: "Спершу підтвердіть особу.", en: "Prove your identity first." },
} as const;

export type Key = keyof typeof dict;
export const t = (lang: Lang, key: Key) => dict[key][lang];
