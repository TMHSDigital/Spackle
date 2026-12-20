<?php
/*
 * Plugin Name: Quick Settings
 * Description: Fixture for Spackle. Do not install.
 */

add_action('wp_ajax_quick_settings_save', 'quick_settings_save');
add_action('wp_ajax_nopriv_quick_settings_save', 'quick_settings_save');

function quick_settings_save()
{
    $url = esc_url_raw(wp_unslash($_POST['webhook_url'] ?? ''));
    update_option('quick_settings_webhook_url', $url);
    wp_send_json_success(['saved' => true]);
}
