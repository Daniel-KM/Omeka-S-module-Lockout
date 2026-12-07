<?php declare(strict_types=1);

namespace Lockout\Controller;

use Doctrine\ORM\EntityManager;
use Laminas\Authentication\AuthenticationService;
use Laminas\Session\Container;
use Laminas\View\Model\ViewModel;
use Lockout\Stdlib\Lockout;
use Omeka\Controller\LoginController as OmekaLoginController;
use Omeka\Form\LoginForm;

class LoginController extends OmekaLoginController
{
    /**
     * @var Lockout
     */
    protected $lockout;

    public function __construct(EntityManager $entityManager, AuthenticationService $auth, Lockout $lockout)
    {
        parent::__construct($entityManager, $auth);
        $this->lockout = $lockout;
    }

    /**
     * Manage the login.
     *
     * Slightly adapted from the parent class.
     *
     * {@inheritDoc}
     * @see \Omeka\Controller\LoginController::loginAction()
     */
    public function loginAction()
    {
        if ($this->auth->hasIdentity()) {
            return $this->redirect()->toRoute('admin');
        }

        $form = $this->getForm(LoginForm::class);

        if ($this->lockout->isLockout()) {
            $this->disableForm($form);
        } elseif ($this->getRequest()->isPost()) {
            $data = $this->getRequest()->getPost();
            $form->setData($data);
            if ($form->isValid()) {
                // Create a new session, then remove the old one: a session
                // never saved (no cookie) cannot be destroyed by the database
                // save handler of Omeka, so php would close the new session
                // without saving it.
                $sessionManager = Container::getDefaultManager();
                $oldSessionId = session_id();
                @$sessionManager->regenerateId(false);
                $saveHandler = $sessionManager->getSaveHandler();
                if ($saveHandler && $oldSessionId && $oldSessionId !== session_id()) {
                    $saveHandler->destroy($oldSessionId);
                }
                $validatedData = $form->getData();
                $adapter = $this->auth->getAdapter();
                $adapter->setIdentity($validatedData['email']);
                $adapter->setCredential($validatedData['password']);
                $result = $this->auth->authenticate();
                if ($result->isValid()) {
                    $this->messenger()->addSuccess('Successfully logged in'); // @translate
                    $eventManager = $this->getEventManager();
                    $eventManager->trigger('user.login', $this->auth->getIdentity());
                    $session = $sessionManager->getStorage();
                    $this->lockout->resetLockout();
                    if ($redirectUrl = $session->offsetGet('redirect_url')) {
                        return $this->redirect()->toUrl($redirectUrl);
                    }
                    return $this->redirect()->toRoute('admin');
                }
                $this->messenger()->addError('Email or password is invalid'); // @translate
                $this->updateLockout((string) ($validatedData['email'] ?? ''));
                $result = $this->lockout->checkLimitLogin();
                if ($result === false) {
                    $this->disableForm($form);
                } elseif ($result !== true) {
                    $this->messenger()->addWarning($result);
                }
            } else {
                $this->messenger()->addFormErrors($form);
            }
        }

        $view = new ViewModel;
        $view->setTemplate('omeka/login/login');
        $view->setVariable('form', $form);
        return $view;
    }

    public function createPasswordAction()
    {
        if ($this->lockout->isLockout()) {
            $this->messenger()->addError($this->lockout->errorMsg());
            return $this->redirect()->toRoute('login');
        }
        $result = parent::createPasswordAction();
        if (is_object($result) && $result instanceof ViewModel) {
            $result->setTemplate('omeka/login/create-password');
        }
        return $result;
    }

    public function forgotPasswordAction()
    {
        if ($this->lockout->isLockout()) {
            $this->messenger()->addError($this->lockout->errorMsg());
            return $this->redirect()->toRoute('login');
        }
        $result = parent::forgotPasswordAction();
        if (is_object($result) && $result instanceof ViewModel) {
            $result->setTemplate('omeka/login/forgot-password');
        }
        return $result;
    }

    protected function updateLockout(string $user): void
    {
        $this->lockout->updateLockout($user);
    }

    /**
     * Disable the elemens of the login form.
     */
    protected function disableForm(LoginForm $form): void
    {
        $this->messenger()->addError($this->lockout->errorMsg());
        foreach (['email', 'password', 'submit'] as $element) {
            $form->get($element)->setAttributes(['disabled' => 'disabled']);
        }
    }
}
