import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Attack Barrier",
  version: packageJson.version,
  copyright: `© ${currentYear}, Attack Barrier.`,
  meta: {
    title: "Attack Barrier — operator console",
    description: "Loopback operator console for the Attack Barrier reverse proxy.",
  },
};
