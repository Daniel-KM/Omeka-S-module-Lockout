<?php declare(strict_types=1);

namespace Lockout\Service\Stdlib;

use Laminas\ServiceManager\Factory\FactoryInterface;
use Lockout\Stdlib\Lockout;
use Psr\Container\ContainerInterface;

class LockoutFactory implements FactoryInterface
{
    public function __invoke(ContainerInterface $services, $requestedName, ?array $options = null)
    {
        $plugins = $services->get('ControllerPluginManager');
        return new Lockout(
            $services->get('Omeka\Settings'),
            $services->get('Omeka\Connection'),
            // Missing while the module Common is not upgraded.
            $services->has('Omeka\ClientIp') ? $services->get('Omeka\ClientIp') : null,
            $services->get('Omeka\Logger'),
            $plugins->has('sendEmail') ? $plugins->get('sendEmail') : null
        );
    }
}
