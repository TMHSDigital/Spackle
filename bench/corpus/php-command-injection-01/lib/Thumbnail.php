<?php
final class Thumbnail
{
    public static function make(string $source, string $size): string
    {
        $target = $source . '.thumb.png';
        $cmd = 'convert ' . escapeshellarg($source) . ' -resize ' . $size . ' ' . escapeshellarg($target);
        shell_exec($cmd);
        return basename($target);
    }
}
