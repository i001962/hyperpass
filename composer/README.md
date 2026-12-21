# Site composer

Mobile-first web composer for your own site, hosted at
https://hyperpass.castrater.xyz/composer/

Sign in with Hyperpass, write a post, add an image, publish, share
the link. Publishing uses the scoped `site.publish` delegation: the
composer holds its own incrementor key and asks Hyperpass to sign
each publish. It never sees your site key or any key file. Take the
permission back anytime in Hyperpass settings.

Caps: 2 MB per image, 8 MB per publish. A draft is kept in this
browser until you publish.
