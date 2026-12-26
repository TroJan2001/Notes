// The name of the library lives here and nowhere else. Change it, and every page follows.
export const site = {
  name: 'TrojanAtlas',
  tagline: 'A cybersecurity field guide',
  lead: 'My working reference for security testing. It starts with method, from scoping and threat modeling to reporting. Then it goes area by area, with techniques, tools and commands. Built from hands-on labs, coursework and research, and I keep adding to it.',
  notice: 'This repository is intended for educational and authorized security testing purposes only. Users are responsible for ensuring ethical and legal use of all materials.',
  author: 'Noureddin Lutfi',
  alias: 'Tr0Jan',
  portfolio: 'https://trojan2001.github.io/',
  // The code of the GoatCounter account that counts page views. While it is empty, nothing is counted and no page changes.
  counter: 'trojan2001',
  links: {
    github: 'https://github.com/TroJan2001',
    linkedin: 'https://www.linkedin.com/in/noureddin-lutfi',
  },
} as const;

// The author, in the words that search engines read.
export const person = { '@type': 'Person', name: site.author, alternateName: site.alias, url: site.portfolio, sameAs: [site.links.github, site.links.linkedin] };
