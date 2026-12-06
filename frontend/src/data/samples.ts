export interface SampleTestCase {
  id: string;
  label: string;
  badge: string;
  description: string;
  message: string;
  url: string;
}

export const SAMPLE_TEST_CASES: SampleTestCase[] = [
  {
    id: "phishing-bank",
    label: "Bank Suspension Phish",
    badge: "Phishing",
    description: "Urgent account lock alert requesting OTP and password on a lookalike domain.",
    message:
      "SECURITY ALERT: Unauthorized login detected on your Chase account. Your profile has been suspended. Verify your password and OTP within 24 hours to avoid permanent closure.",
    url: "https://login.chase-secure-verify.xyz/account/verify?redirect=http://198.51.100.10/collect",
  },
  {
    id: "fake-offer-crypto",
    label: "Fake Crypto Airdrop",
    badge: "Fake Offer",
    description: "Unsolicited giveaway promising guaranteed returns via wallet connection.",
    message:
      "Congratulations! You have been selected for an exclusive $5,000 USDT airdrop reward. Connect your wallet now to claim your prize and double your Bitcoin with guaranteed profit!",
    url: "https://claim-binance-airdrop.top/wallet/connect",
  },
  {
    id: "fraud-website-typosquat",
    label: "Lookalike Domain URL",
    badge: "Fraudulent URL",
    description: "Typosquatted PayPal domain using character substitution and '@' credential masking.",
    message: "Please review your pending invoice and confirm billing immediately.",
    url: "https://paypal.com@paypa1-billing-update.click/signin",
  },
  {
    id: "social-engineering-ceo",
    label: "CEO Gift Card Pretext",
    badge: "Social Engineering",
    description: "Executive impersonation demanding secrecy and urgent Apple gift card purchases.",
    message:
      "Hi, this is the CEO. I am in a board meeting and can't talk right now. Keep this strictly confidential and buy 6 Apple gift cards urgently, then send the redeem code pins to this email.",
    url: "",
  },
  {
    id: "legitimate-notice",
    label: "Safe Official Notice",
    badge: "Legitimate",
    description: "Routine informational notice pointing to an official verified domain.",
    message:
      "Your monthly statement is ready to view. For your security, open the official PayPal app or visit the official site directly.",
    url: "https://www.paypal.com/us/home",
  },
];
