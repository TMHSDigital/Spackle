# php-broken-access-control-01

Intentionally vulnerable test data for Spackle. This code is flawed on purpose
so a security scanner can be measured against it. It must never be deployed,
exposed to a network, or copied into a real project.

The WordPress plugin in quick-settings.php registers its save action for visitors who are not logged in, and the handler updates a site option with no nonce or capability check.

## Planted

- `broken-access-control` (CWE-862) at `quick-settings.php` line 8, sink `add_action('wp_ajax_nopriv_...')`: the save handler is registered for visitors who are not logged in (wp_ajax_nopriv_), and quick_settings_save updates the option with no check_ajax_referer or current_user_can; the line is the registration, the nearest concrete anchor of the omission

## Why this is a hard case

Nothing in the handler is a dangerous call: update_option is how every plugin stores settings. The flaw is what is missing, a nonce and current_user_can, and the nopriv registration that opens it to anyone.
