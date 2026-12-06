-- Wrong MFA codes per login challenge; the challenge is dropped after five.
ALTER TABLE `login_challenges` ADD `attempts` integer DEFAULT 0 NOT NULL;
