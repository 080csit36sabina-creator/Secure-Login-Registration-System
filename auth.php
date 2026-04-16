<?php
session_start();
header('Content-Type: application/json');

// Simulated user database (in production, use a real DB with hashed passwords)
$users_file = __DIR__ . '/users.json';

function load_users($file) {
    if (!file_exists($file)) return [];
    return json_decode(file_get_contents($file), true) ?? [];
}

function save_users($file, $users) {
    file_put_contents($file, json_encode($users, JSON_PRETTY_PRINT));
}

$action = $_POST['action'] ?? '';

if ($action === 'register') {
    $name     = trim($_POST['name'] ?? '');
    $email    = strtolower(trim($_POST['email'] ?? ''));
    $password = $_POST['password'] ?? '';

    if (!$name || !$email || !$password) {
        echo json_encode(['success' => false, 'message' => 'All fields are required.']);
        exit;
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        echo json_encode(['success' => false, 'message' => 'Invalid email address.']);
        exit;
    }
    if (strlen($password) < 6) {
        echo json_encode(['success' => false, 'message' => 'Password must be at least 6 characters.']);
        exit;
    }

    $users = load_users($users_file);
    foreach ($users as $u) {
        if ($u['email'] === $email) {
            echo json_encode(['success' => false, 'message' => 'Email already registered.']);
            exit;
        }
    }

    $users[] = [
        'id'       => uniqid(),
        'name'     => $name,
        'email'    => $email,
        'password' => password_hash($password, PASSWORD_DEFAULT),
        'created'  => date('Y-m-d H:i:s'),
    ];
    save_users($users_file, $users);

    echo json_encode(['success' => true, 'message' => 'Account created! You can now log in.']);

} elseif ($action === 'login') {
    $email    = strtolower(trim($_POST['email'] ?? ''));
    $password = $_POST['password'] ?? '';

    if (!$email || !$password) {
        echo json_encode(['success' => false, 'message' => 'Email and password are required.']);
        exit;
    }

    $users = load_users($users_file);
    foreach ($users as $u) {
        if ($u['email'] === $email && password_verify($password, $u['password'])) {
            $_SESSION['user_id']   = $u['id'];
            $_SESSION['user_name'] = $u['name'];
            $_SESSION['user_email'] = $u['email'];
            echo json_encode(['success' => true, 'message' => 'Welcome back, ' . $u['name'] . '!', 'name' => $u['name']]);
            exit;
        }
    }

    echo json_encode(['success' => false, 'message' => 'Invalid email or password.']);

} elseif ($action === 'logout') {
    session_destroy();
    echo json_encode(['success' => true, 'message' => 'Logged out.']);

} elseif ($action === 'status') {
    if (!empty($_SESSION['user_id'])) {
        echo json_encode(['loggedIn' => true, 'name' => $_SESSION['user_name'], 'email' => $_SESSION['user_email']]);
    } else {
        echo json_encode(['loggedIn' => false]);
    }

} else {
    echo json_encode(['success' => false, 'message' => 'Unknown action.']);
}
?>
