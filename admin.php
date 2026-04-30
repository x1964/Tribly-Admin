<?php
/**
 * =============================================================================
 * TRIBLY ADMIN PANEL - DATABASE ADAPTED VERSION
 * =============================================================================
 */

// =============================================================================
// SECURITY HEADERS
// =============================================================================
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");
header("X-XSS-Protection: 1; mode=block");
header("Referrer-Policy: strict-origin-when-cross-origin");

// =============================================================================
// ERROR HANDLING
// =============================================================================
error_reporting(E_ALL);
ini_set('display_errors', 0);
ini_set('log_errors', 1);
ini_set('error_log', __DIR__ . '/admin_errors.log');

// Session Security
ini_set('session.cookie_httponly', 1);
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']));
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', 1);
ini_set('session.use_only_cookies', 1);
ini_set('session.gc_maxlifetime', 1800);

session_start();

// =============================================================================
// DATABASE CONFIGURATION (من قاعدة البيانات الموجودة)
// =============================================================================
define('DB_USER', 'if0_41786829');
define('DB_PASS', 'LSKaSjavCYgox');
define('DB_NAME', 'if0_41786829_tribly');
define('DB_CHARSET', 'utf8mb4');

define('MAX_LOGIN_ATTEMPTS', 5);
define('LOCKOUT_TIME', 900);
define('SESSION_LIFETIME', 1800);
define('CSRF_TOKEN_LIFETIME', 3600);
define('RATE_LIMIT_REQUESTS', 100);
define('RATE_LIMIT_WINDOW', 60);

// =============================================================================
// DATABASE CONNECTION
// =============================================================================
class Database {
    private static ?PDO $instance = null;

    public static function getInstance(): PDO {
        if (self::$instance === null) {
            try {
                $dsn = "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=" . DB_CHARSET;
                $options = [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false,
                ];
                self::$instance = new PDO($dsn, DB_USER, DB_PASS, $options);
            } catch (PDOException $e) {
                error_log("Database connection failed: " . $e->getMessage());
                die("Database connection error. Please contact administrator.");
            }
        }
        return self::$instance;
    }
}

// =============================================================================
// SECURITY HELPER CLASS
// =============================================================================
class Security {
    public static function generateCSRFToken(): string {
        if (empty($_SESSION['csrf_token']) || empty($_SESSION['csrf_token_time']) || time() - $_SESSION['csrf_token_time'] > CSRF_TOKEN_LIFETIME) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $_SESSION['csrf_token_time'] = time();
        }
        return $_SESSION['csrf_token'];
    }

    public static function validateCSRFToken(?string $token): bool {
        if (empty($token) || empty($_SESSION['csrf_token'])) return false;
        return hash_equals($_SESSION['csrf_token'], $token);
    }

    public static function checkRateLimit(string $identifier): bool {
        $key = 'rate_' . md5($identifier);
        if (!isset($_SESSION[$key])) {
            $_SESSION[$key] = ['count' => 0, 'start' => time()];
        }
        if (time() - $_SESSION[$key]['start'] > RATE_LIMIT_WINDOW) {
            $_SESSION[$key] = ['count' => 1, 'start' => time()];
            return true;
        }
        $_SESSION[$key]['count']++;
        return $_SESSION[$key]['count'] <= RATE_LIMIT_REQUESTS;
    }

    public static function getClientIP(): string {
        $headers = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'REMOTE_ADDR'];
        foreach ($headers as $header) {
            if (!empty($_SERVER[$header])) {
                $ip = explode(',', $_SERVER[$header])[0];
                if (filter_var(trim($ip), FILTER_VALIDATE_IP)) return trim($ip);
            }
        }
        return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }

    public static function sanitize($input) {
        if (is_array($input)) {
            return array_map(fn($v) => self::sanitize($v), $input);
        }
        return htmlspecialchars(trim($input), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    public static function generateFingerprint(): string {
        return hash('sha256', ($_SERVER['HTTP_USER_AGENT'] ?? '') . self::getClientIP());
    }

    public static function validateSession(): bool {
        if (empty($_SESSION['admin_logged_in']) || empty($_SESSION['fingerprint']) || empty($_SESSION['last_activity'])) {
            return false;
        }
        if (time() - $_SESSION['last_activity'] > SESSION_LIFETIME) {
            self::destroySession();
            return false;
        }
        if (!hash_equals($_SESSION['fingerprint'], self::generateFingerprint())) {
            self::destroySession();
            return false;
        }
        $_SESSION['last_activity'] = time();
        return true;
    }

    public static function destroySession(): void {
        $_SESSION = [];
        if (ini_get("session.use_cookies")) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params["path"], $params["domain"], $params["secure"], $params["httponly"]);
        }
        session_destroy();
    }

    public static function logAdmin(int $userId, string $action, string $details = ''): void {
        try {
            $db = Database::getInstance();
            $stmt = $db->prepare("INSERT INTO admin_logs (user_id, action, details, ip_address, user_agent, created_at) VALUES (?, ?, ?, ?, ?, NOW())");
            $stmt->execute([$userId, $action, $details, self::getClientIP(), $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown']);
        } catch (PDOException $e) {
            error_log("Admin log failed: " . $e->getMessage());
        }
    }
}

// =============================================================================
// ADMIN CONTROLLER
// =============================================================================
class AdminController {
    private PDO $db;

    public function __construct() {
        $this->db = Database::getInstance();
    }

    public function login(string $username, string $password): array {
        try {
            // البحث عن المستخدم - متوافق مع جدول users الموجود
            $stmt = $this->db->prepare("
                SELECT id, username, email, password, display_name as full_name, avatar, role, is_active, verified as is_verified
                FROM users
                WHERE (username = ? OR email = ?)
                LIMIT 1
            ");
            $stmt->execute([$username, $username]);
            $user = $stmt->fetch();

            if (!$user || !password_verify($password, $user['password'])) {
                Security::logAdmin(0, 'failed_login', "Failed login for: $username");
                return ['success' => false, 'message' => 'Invalid credentials'];
            }

            // التحقق من الصلاحيات - admins فقط
            if (!in_array($user['role'], ['admin', 'moderator'])) {
                return ['success' => false, 'message' => 'Access denied. Admin privileges required.'];
            }

            if (!$user['is_active']) {
                return ['success' => false, 'message' => 'Account is deactivated'];
            }

            session_regenerate_id(true);

            $_SESSION['admin_logged_in'] = true;
            $_SESSION['admin_id'] = $user['id'];
            $_SESSION['admin_username'] = $user['username'];
            $_SESSION['admin_role'] = $user['role'];
            $_SESSION['admin_name'] = $user['full_name'] ?? $user['username'];
            $_SESSION['admin_avatar'] = $user['avatar'];
            $_SESSION['fingerprint'] = Security::generateFingerprint();
            $_SESSION['last_activity'] = time();

            $ip = Security::getClientIP();
            $stmt = $this->db->prepare("UPDATE users SET last_login = NOW(), last_ip = ?, last_seen = NOW() WHERE id = ?");
            $stmt->execute([$ip, $user['id']]);

            Security::logAdmin($user['id'], 'login', 'Admin login successful');

            return ['success' => true, 'message' => 'Login successful'];
        } catch (PDOException $e) {
            error_log("Login error: " . $e->getMessage());
            return ['success' => false, 'message' => 'System error occurred'];
        }
    }

    public function getDashboardStats(): array {
        try {
            $stats = [];
            $stmt = $this->db->query("SELECT COUNT(*) as total FROM users");
            $stats['total_users'] = $stmt->fetch()['total'];

            $stmt = $this->db->query("SELECT COUNT(*) as active FROM users WHERE last_seen > DATE_SUB(NOW(), INTERVAL 24 HOUR)");
            $stats['active_users'] = $stmt->fetch()['active'];

            $stmt = $this->db->query("SELECT COUNT(*) as new FROM users WHERE DATE(created_at) = CURDATE()");
            $stats['new_users_today'] = $stmt->fetch()['new'];

            $stmt = $this->db->query("SELECT COUNT(*) as total FROM posts");
            $stats['total_posts'] = $stmt->fetch()['total'];

            $stmt = $this->db->query("SELECT COUNT(*) as total FROM circles");
            $stats['total_circles'] = $stmt->fetch()['total'];

            // توزيع الأدوار
            $stmt = $this->db->query("SELECT role, COUNT(*) as count FROM users GROUP BY role");
            $stats['role_distribution'] = $stmt->fetchAll();

            // نمو المستخدمين آخر 7 أيام
            $stmt = $this->db->query("
                SELECT DATE(created_at) as date, COUNT(*) as count
                FROM users
                WHERE created_at > DATE_SUB(NOW(), INTERVAL 7 DAY)
                GROUP BY DATE(created_at)
                ORDER BY date ASC
            ");
            $stats['user_growth'] = $stmt->fetchAll();

            return $stats;
        } catch (PDOException $e) {
            error_log("Dashboard error: " . $e->getMessage());
            return [];
        }
    }

    public function getUsers(int $page = 1, int $perPage = 20, array $filters = []): array {
        try {
            $offset = ($page - 1) * $perPage;
            $where = "WHERE 1=1";
            $params = [];

            if (!empty($filters['search'])) {
                $where .= " AND (username LIKE ? OR email LIKE ? OR display_name LIKE ?)";
                $search = '%' . $filters['search'] . '%';
                $params = array_merge($params, [$search, $search, $search]);
            }

            if (!empty($filters['role'])) {
                $where .= " AND role = ?";
                $params[] = $filters['role'];
            }

            $countStmt = $this->db->prepare("SELECT COUNT(*) as total FROM users $where");
            $countStmt->execute($params);
            $total = $countStmt->fetch()['total'];

            $stmt = $this->db->prepare("
                SELECT id, username, email, display_name as full_name, avatar, role, is_active, verified as is_verified,
                       created_at, last_seen, last_ip
                FROM users
                $where
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
            ");
            $params[] = $perPage;
            $params[] = $offset;
            $stmt->execute($params);
            $users = $stmt->fetchAll();

            return [
                'users' => $users,
                'total' => $total,
                'pages' => ceil($total / $perPage),
                'current_page' => $page
            ];
        } catch (PDOException $e) {
            error_log("Get users error: " . $e->getMessage());
            return ['users' => [], 'total' => 0, 'pages' => 0, 'current_page' => 1];
        }
    }

    public function getUser(int $id): ?array {
        try {
            $stmt = $this->db->prepare("
                SELECT id, username, email, display_name as full_name, avatar, role, is_active, verified as is_verified,
                       bio, location, created_at, last_seen, last_ip
                FROM users WHERE id = ?
            ");
            $stmt->execute([$id]);
            return $stmt->fetch() ?: null;
        } catch (PDOException $e) {
            error_log("Get user error: " . $e->getMessage());
            return null;
        }
    }

    public function updateUser(int $id, array $data): array {
        try {
            $stmt = $this->db->prepare("
                UPDATE users
                SET username = ?, email = ?, display_name = ?, role = ?, is_active = ?, verified = ?
                WHERE id = ?
            ");
            $stmt->execute([
                $data['username'],
                $data['email'],
                $data['full_name'],
                $data['role'],
                (int)$data['is_active'],
                (int)$data['is_verified'],
                $id
            ]);

            Security::logAdmin($_SESSION['admin_id'], 'update_user', "Updated user ID: $id");
            return ['success' => true, 'message' => 'User updated successfully'];
        } catch (PDOException $e) {
            error_log("Update user error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to update user'];
        }
    }

    public function deleteUser(int $id): array {
        try {
            if ($id === ($_SESSION['admin_id'] ?? 0)) {
                return ['success' => false, 'message' => 'Cannot delete your own account'];
            }
            $stmt = $this->db->prepare("DELETE FROM users WHERE id = ?");
            $stmt->execute([$id]);
            Security::logAdmin($_SESSION['admin_id'], 'delete_user', "Deleted user ID: $id");
            return ['success' => true, 'message' => 'User deleted successfully'];
        } catch (PDOException $e) {
            error_log("Delete user error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to delete user'];
        }
    }

    public function getPosts(int $page = 1, int $perPage = 20): array {
        try {
            $offset = ($page - 1) * $perPage;

            $countStmt = $this->db->query("SELECT COUNT(*) as total FROM posts");
            $total = $countStmt->fetch()['total'];

            $stmt = $this->db->prepare("
                SELECT p.*, u.username, u.avatar,
                    (SELECT COUNT(*) FROM post_likes WHERE post_id = p.id) as likes_count,
                    (SELECT COUNT(*) FROM comments WHERE post_id = p.id) as comments_count
                FROM posts p
                LEFT JOIN users u ON p.user_id = u.id
                ORDER BY p.created_at DESC
                LIMIT ? OFFSET ?
            ");
            $stmt->execute([$perPage, $offset]);

            return [
                'posts' => $stmt->fetchAll(),
                'total' => $total,
                'pages' => ceil($total / $perPage),
                'current_page' => $page
            ];
        } catch (PDOException $e) {
            error_log("Get posts error: " . $e->getMessage());
            return ['posts' => [], 'total' => 0, 'pages' => 0, 'current_page' => 1];
        }
    }

    public function deletePost(int $id): array {
        try {
            $stmt = $this->db->prepare("DELETE FROM posts WHERE id = ?");
            $stmt->execute([$id]);
            Security::logAdmin($_SESSION['admin_id'], 'delete_post', "Deleted post ID: $id");
            return ['success' => true, 'message' => 'Post deleted successfully'];
        } catch (PDOException $e) {
            error_log("Delete post error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to delete post'];
        }
    }

    public function getCircles(int $page = 1, int $perPage = 20): array {
        try {
            $offset = ($page - 1) * $perPage;

            $countStmt = $this->db->query("SELECT COUNT(*) as total FROM circles");
            $total = $countStmt->fetch()['total'];

            $stmt = $this->db->prepare("
                SELECT c.*, u.username as creator_name,
                    (SELECT COUNT(*) FROM circle_members WHERE circle_id = c.id) as members_count
                FROM circles c
                LEFT JOIN users u ON c.creator_id = u.id
                ORDER BY c.created_at DESC
                LIMIT ? OFFSET ?
            ");
            $stmt->execute([$perPage, $offset]);

            return [
                'circles' => $stmt->fetchAll(),
                'total' => $total,
                'pages' => ceil($total / $perPage),
                'current_page' => $page
            ];
        } catch (PDOException $e) {
            error_log("Get circles error: " . $e->getMessage());
            return ['circles' => [], 'total' => 0, 'pages' => 0, 'current_page' => 1];
        }
    }

    public function deleteCircle(int $id): array {
        try {
            $stmt = $this->db->prepare("DELETE FROM circles WHERE id = ?");
            $stmt->execute([$id]);
            Security::logAdmin($_SESSION['admin_id'], 'delete_circle', "Deleted circle ID: $id");
            return ['success' => true, 'message' => 'Circle deleted successfully'];
        } catch (PDOException $e) {
            error_log("Delete circle error: " . $e->getMessage());
            return ['success' => false, 'message' => 'Failed to delete circle'];
        }
    }

    public function getAdminLogs(int $page = 1, int $perPage = 50): array {
        try {
            $offset = ($page - 1) * $perPage;
            $countStmt = $this->db->query("SELECT COUNT(*) as total FROM admin_logs");
            $total = $countStmt->fetch()['total'];

            $stmt = $this->db->prepare("
                SELECT a.*, u.username
                FROM admin_logs a
                LEFT JOIN users u ON a.user_id = u.id
                ORDER BY a.created_at DESC
                LIMIT ? OFFSET ?
            ");
            $stmt->execute([$perPage, $offset]);

            return [
                'logs' => $stmt->fetchAll(),
                'total' => $total,
                'pages' => ceil($total / $perPage),
                'current_page' => $page
            ];
        } catch (PDOException $e) {
            error_log("Get admin logs error: " . $e->getMessage());
            return ['logs' => [], 'total' => 0, 'pages' => 0, 'current_page' => 1];
        }
    }
}

// =============================================================================
// HANDLE REQUESTS
// =============================================================================
$admin = new AdminController();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['ajax_action'])) {
    header('Content-Type: application/json');

    if (!Security::validateCSRFToken($_POST['csrf_token'] ?? null)) {
        echo json_encode(['success' => false, 'message' => 'Invalid security token']);
        exit;
    }

    if (!Security::checkRateLimit(Security::getClientIP())) {
        echo json_encode(['success' => false, 'message' => 'Too many requests']);
        exit;
    }

    $action = $_POST['ajax_action'];

    if ($action === 'login') {
        $result = $admin->login($_POST['username'] ?? '', $_POST['password'] ?? '');
        echo json_encode($result);
        exit;
    }

    if (!Security::validateSession()) {
        echo json_encode(['success' => false, 'message' => 'Session expired', 'redirect' => true]);
        exit;
    }

    switch ($action) {
        case 'logout':
            Security::logAdmin($_SESSION['admin_id'], 'logout', 'Logged out');
            Security::destroySession();
            echo json_encode(['success' => true, 'message' => 'Logged out']);
            break;
        case 'get_dashboard':
            echo json_encode(['success' => true, 'data' => $admin->getDashboardStats()]);
            break;
        case 'get_users':
            $page = (int)($_POST['page'] ?? 1);
            $filters = ['search' => $_POST['search'] ?? '', 'role' => $_POST['role'] ?? ''];
            echo json_encode(['success' => true, 'data' => $admin->getUsers($page, 20, $filters)]);
            break;
        case 'get_user':
            echo json_encode(['success' => true, 'data' => $admin->getUser((int)($_POST['user_id'] ?? 0))]);
            break;
        case 'update_user':
            $data = [
                'username' => $_POST['username'] ?? '',
                'email' => $_POST['email'] ?? '',
                'full_name' => $_POST['full_name'] ?? '',
                'role' => $_POST['role'] ?? 'user',
                'is_active' => $_POST['is_active'] ?? 1,
                'is_verified' => $_POST['is_verified'] ?? 0
            ];
            echo json_encode($admin->updateUser((int)($_POST['user_id'] ?? 0), $data));
            break;
        case 'delete_user':
            echo json_encode($admin->deleteUser((int)($_POST['user_id'] ?? 0)));
            break;
        case 'get_posts':
            echo json_encode(['success' => true, 'data' => $admin->getPosts((int)($_POST['page'] ?? 1))]);
            break;
        case 'delete_post':
            echo json_encode($admin->deletePost((int)($_POST['post_id'] ?? 0)));
            break;
        case 'get_circles':
            echo json_encode(['success' => true, 'data' => $admin->getCircles((int)($_POST['page'] ?? 1))]);
            break;
        case 'delete_circle':
            echo json_encode($admin->deleteCircle((int)($_POST['circle_id'] ?? 0)));
            break;
        case 'get_admin_logs':
            echo json_encode(['success' => true, 'data' => $admin->getAdminLogs((int)($_POST['page'] ?? 1))]);
            break;
        default:
            echo json_encode(['success' => false, 'message' => 'Invalid action']);
    }
    exit;
}

$isLoggedIn = Security::validateSession();
$csrfToken = Security::generateCSRFToken();

// التحقق من وجود مستخدم Admin في قاعدة البيانات
if ($isLoggedIn) {
    $db = Database::getInstance();
    $stmt = $db->prepare("SELECT role FROM users WHERE id = ?");
    $stmt->execute([$_SESSION['admin_id']]);
    $userRole = $stmt->fetchColumn();
    if (!in_array($userRole, ['admin', 'moderator'])) {
        Security::destroySession();
        $isLoggedIn = false;
    }
}
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Tribly Admin Panel</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Cairo', sans-serif;
            background: #0f0f1a;
            color: #ffffff;
            direction: rtl;
        }
        :root {
            --primary: #00B248;
            --primary-dark: #009940;
            --surface: #1a1a2e;
            --surface-light: #252540;
            --border: #2a2a45;
            --danger: #FF5252;
            --success: #00C853;
            --warning: #FFB300;
            --info: #448AFF;
            --radius: 12px;
        }
        .login-container {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            background: linear-gradient(135deg, #0f0f1a 0%, #1a1a2e 100%);
        }
        .login-box {
            background: var(--surface);
            border-radius: var(--radius);
            padding: 40px;
            width: 100%;
            max-width: 400px;
            border: 1px solid var(--border);
        }
        .login-logo { text-align: center; margin-bottom: 30px; }
        .login-logo i { font-size: 48px; color: var(--primary); }
        .login-logo h1 { font-size: 24px; margin-top: 10px; }
        .form-group { margin-bottom: 20px; }
        .form-group label { display: block; margin-bottom: 8px; font-size: 14px; }
        .form-control {
            width: 100%;
            padding: 12px 15px;
            background: #0f0f1a;
            border: 1px solid var(--border);
            border-radius: 8px;
            color: white;
            font-family: inherit;
        }
        .form-control:focus { outline: none; border-color: var(--primary); }
        .btn {
            padding: 12px 24px;
            border-radius: 8px;
            font-family: inherit;
            font-weight: 600;
            cursor: pointer;
            border: none;
            transition: all 0.3s;
        }
        .btn-primary {
            background: var(--primary);
            color: white;
            width: 100%;
        }
        .btn-primary:hover { background: var(--primary-dark); transform: translateY(-2px); }
        .btn-danger { background: var(--danger); color: white; }
        .btn-secondary { background: var(--surface-light); color: white; border: 1px solid var(--border); }
        .alert {
            padding: 12px;
            border-radius: 8px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .alert-danger { background: rgba(255, 82, 82, 0.1); border: 1px solid var(--danger); color: var(--danger); }
        .alert-success { background: rgba(0, 200, 83, 0.1); border: 1px solid var(--success); color: var(--success); }
        .dashboard { display: flex; min-height: 100vh; }
        .sidebar {
            width: 280px;
            background: var(--surface);
            border-left: 1px solid var(--border);
            position: fixed;
            right: 0;
            top: 0;
            bottom: 0;
            overflow-y: auto;
        }
        .sidebar-header { padding: 25px; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 15px; }
        .sidebar-logo {
            width: 45px; height: 45px;
            background: var(--primary);
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 22px;
        }
        .sidebar-menu { padding: 20px; }
        .menu-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px;
            border-radius: 8px;
            color: #a0a0a0;
            cursor: pointer;
            margin-bottom: 5px;
        }
        .menu-item:hover, .menu-item.active { background: var(--primary); color: white; }
        .sidebar-footer { padding: 20px; border-top: 1px solid var(--border); }
        .main-content { flex: 1; margin-right: 280px; padding: 30px; }
        .page-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; flex-wrap: wrap; gap: 15px; }
        .page-title h1 { font-size: 28px; }
        .page-title p { color: #a0a0a0; margin-top: 5px; }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: var(--surface);
            border-radius: var(--radius);
            padding: 20px;
            border: 1px solid var(--border);
        }
        .stat-icon {
            width: 45px; height: 45px;
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 15px;
        }
        .stat-icon.green { background: rgba(0, 200, 83, 0.15); color: var(--success); }
        .stat-icon.blue { background: rgba(68, 138, 255, 0.15); color: var(--info); }
        .stat-icon.orange { background: rgba(255, 179, 0, 0.15); color: var(--warning); }
        .stat-icon.red { background: rgba(255, 82, 82, 0.15); color: var(--danger); }
        .stat-value { font-size: 28px; font-weight: 700; margin-bottom: 5px; }
        .stat-label { color: #a0a0a0; font-size: 13px; }
        .card {
            background: var(--surface);
            border-radius: var(--radius);
            border: 1px solid var(--border);
            margin-bottom: 30px;
            overflow: hidden;
        }
        .card-header {
            padding: 20px;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
        }
        .card-body { padding: 20px; }
        .card-footer { padding: 15px 20px; border-top: 1px solid var(--border); background: var(--surface-light); }
        .table { width: 100%; border-collapse: collapse; }
        .table th, .table td { padding: 12px; text-align: right; border-bottom: 1px solid var(--border); }
        .table th { background: var(--surface-light); font-weight: 600; color: #a0a0a0; }
        .table tr:hover td { background: var(--surface-light); }
        .user-cell { display: flex; align-items: center; gap: 12px; }
        .avatar {
            width: 40px; height: 40px;
            border-radius: 10px;
            background: var(--primary);
            display: flex;
            align-items: center;
            justify-content: center;
            font-weight: bold;
        }
        .avatar img { width: 100%; height: 100%; object-fit: cover; border-radius: 10px; }
        .badge {
            display: inline-flex;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 12px;
        }
        .badge-success { background: rgba(0, 200, 83, 0.15); color: var(--success); }
        .badge-danger { background: rgba(255, 82, 82, 0.15); color: var(--danger); }
        .badge-warning { background: rgba(255, 179, 0, 0.15); color: var(--warning); }
        .badge-info { background: rgba(68, 138, 255, 0.15); color: var(--info); }
        .actions { display: flex; gap: 8px; }
        .btn-sm { padding: 6px 12px; font-size: 12px; }
        .filters { display: flex; gap: 15px; flex-wrap: wrap; margin-bottom: 20px; }
        .filter-group { flex: 1; min-width: 150px; }
        .filter-group label { display: block; margin-bottom: 5px; font-size: 13px; color: #a0a0a0; }
        .pagination { display: flex; justify-content: center; gap: 8px; margin-top: 20px; }
        .pagination button {
            padding: 8px 12px;
            background: var(--surface-light);
            border: 1px solid var(--border);
            border-radius: 6px;
            color: white;
            cursor: pointer;
        }
        .pagination button.active { background: var(--primary); }
        .pagination button:disabled { opacity: 0.5; cursor: not-allowed; }
        .section { display: none; }
        .section.active { display: block; }
        .loading { text-align: center; padding: 40px; }
        .spinner {
            width: 40px; height: 40px;
            border: 3px solid var(--border);
            border-top-color: var(--primary);
            border-radius: 50%;
            animation: spin 1s linear infinite;
            margin: 0 auto;
        }
        @keyframes spin { to { transform: rotate(360deg); } }
        .empty-state { text-align: center; padding: 50px; }
        .empty-state i { font-size: 50px; color: #a0a0a0; margin-bottom: 15px; }
        .toast-container {
            position: fixed;
            top: 20px;
            left: 20px;
            z-index: 1000;
        }
        .toast {
            background: var(--surface);
            padding: 12px 20px;
            border-radius: 8px;
            margin-bottom: 10px;
            display: flex;
            align-items: center;
            gap: 10px;
            border-right: 3px solid;
        }
        .toast.success { border-color: var(--success); }
        .toast.error { border-color: var(--danger); }
        .modal-overlay {
            position: fixed;
            top: 0; left: 0; right: 0; bottom: 0;
            background: rgba(0,0,0,0.7);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 1000;
            opacity: 0;
            visibility: hidden;
            transition: all 0.3s;
        }
        .modal-overlay.active { opacity: 1; visibility: visible; }
        .modal {
            background: var(--surface);
            border-radius: var(--radius);
            width: 100%;
            max-width: 500px;
        }
        .modal-header { padding: 20px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; }
        .modal-body { padding: 20px; }
        .modal-footer { padding: 15px 20px; border-top: 1px solid var(--border); display: flex; justify-content: flex-end; gap: 10px; }
        .modal-close { background: none; border: none; color: white; font-size: 24px; cursor: pointer; }
        @media (max-width: 768px) {
            .sidebar { transform: translateX(100%); transition: transform 0.3s; }
            .sidebar.active { transform: translateX(0); }
            .main-content { margin-right: 0; }
            .mobile-menu-btn {
                display: block;
                position: fixed;
                bottom: 20px;
                left: 20px;
                background: var(--primary);
                border: none;
                width: 50px;
                height: 50px;
                border-radius: 50%;
                color: white;
                font-size: 20px;
                cursor: pointer;
                z-index: 100;
            }
        }
        .mobile-menu-btn { display: none; }
        .grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 20px; }
        @media (max-width: 768px) { .grid-2 { grid-template-columns: 1fr; } }
        .chart-container { height: 300px; }
        .text-muted { color: #a0a0a0; }
        select.form-control, input.form-control { background: #0f0f1a; color: white; }
    </style>
</head>
<body>
    <div class="toast-container" id="toastContainer"></div>

    <?php if (!$isLoggedIn): ?>
    <div class="login-container">
        <div class="login-box">
            <div class="login-logo">
                <i class="fas fa-shield-halved"></i>
                <h1>Tribly Admin</h1>
                <p class="text-muted">لوحة تحكم آمنة</p>
            </div>
            <div id="loginAlert" class="alert" style="display: none;"></div>
            <form id="loginForm">
                <input type="hidden" name="csrf_token" value="<?php echo $csrfToken; ?>">
                <input type="hidden" name="ajax_action" value="login">
                <div class="form-group">
                    <label>اسم المستخدم أو البريد الإلكتروني</label>
                    <input type="text" id="username" name="username" class="form-control" required>
                </div>
                <div class="form-group">
                    <label>كلمة المرور</label>
                    <input type="password" id="password" name="password" class="form-control" required>
                </div>
                <button type="submit" class="btn btn-primary" id="loginBtn">تسجيل الدخول <i class="fas fa-arrow-left"></i></button>
            </form>
        </div>
    </div>
    <?php else: ?>

    <div class="dashboard">
        <button class="mobile-menu-btn" id="mobileMenuBtn"><i class="fas fa-bars"></i></button>
        <aside class="sidebar" id="sidebar">
            <div class="sidebar-header">
                <div class="sidebar-logo"><i class="fas fa-shield-halved"></i></div>
                <div><h2>Tribly Admin</h2><span class="text-muted">لوحة التحكم</span></div>
            </div>
            <nav class="sidebar-menu">
                <div class="menu-item active" data-section="dashboard"><i class="fas fa-home"></i> لوحة التحكم</div>
                <div class="menu-item" data-section="users"><i class="fas fa-users"></i> المستخدمين</div>
                <div class="menu-item" data-section="posts"><i class="fas fa-newspaper"></i> المنشورات</div>
                <div class="menu-item" data-section="circles"><i class="fas fa-circle-nodes"></i> الدوائر</div>
                <div class="menu-item" data-section="logs"><i class="fas fa-history"></i> سجل العمليات</div>
            </nav>
            <div class="sidebar-footer">
                <div class="admin-info" style="display: flex; align-items: center; gap: 12px; margin-bottom: 15px;">
                    <div class="avatar"><?php echo mb_substr($_SESSION['admin_name'] ?? 'A', 0, 1); ?></div>
                    <div><strong><?php echo htmlspecialchars($_SESSION['admin_name'] ?? 'Admin'); ?></strong><br><small><?php echo htmlspecialchars($_SESSION['admin_role'] ?? 'admin'); ?></small></div>
                </div>
                <button class="btn btn-danger" style="width:100%" onclick="logout()"><i class="fas fa-sign-out-alt"></i> تسجيل الخروج</button>
            </div>
        </aside>

        <main class="main-content">
            <!-- Dashboard -->
            <section class="section active" id="section-dashboard">
                <div class="page-header">
                    <div class="page-title"><h1>لوحة التحكم</h1><p>مرحباً <?php echo htmlspecialchars($_SESSION['admin_name'] ?? 'Admin'); ?></p></div>
                    <button class="btn btn-secondary" onclick="loadDashboard()"><i class="fas fa-refresh"></i> تحديث</button>
                </div>
                <div class="stats-grid" id="statsGrid"><div class="loading"><div class="spinner"></div></div></div>
                <div class="grid-2">
                    <div class="card"><div class="card-header"><h3><i class="fas fa-chart-line"></i> نمو المستخدمين</h3></div><div class="card-body"><div class="chart-container"><canvas id="userGrowthChart"></canvas></div></div></div>
                    <div class="card"><div class="card-header"><h3><i class="fas fa-pie-chart"></i> توزيع الأدوار</h3></div><div class="card-body"><div class="chart-container"><canvas id="roleChart"></canvas></div></div></div>
                </div>
            </section>

            <!-- Users -->
            <section class="section" id="section-users">
                <div class="page-header"><div class="page-title"><h1>المستخدمين</h1><p>إدارة حسابات المستخدمين</p></div></div>
                <div class="card">
                    <div class="card-header"><h3><i class="fas fa-users"></i> قائمة المستخدمين</h3></div>
                    <div class="card-body">
                        <div class="filters">
                            <div class="filter-group"><label>بحث</label><input type="text" id="userSearch" class="form-control" placeholder="اسم المستخدم أو البريد"></div>
                            <div class="filter-group"><label>الدور</label><select id="userRoleFilter" class="form-control"><option value="">الكل</option><option value="user">مستخدم</option><option value="moderator">مشرف</option><option value="admin">أدمن</option></select></div>
                            <div class="filter-group"><button class="btn btn-primary" onclick="loadUsers()"><i class="fas fa-search"></i> بحث</button></div>
                        </div>
                        <div class="table-container"><table class="table"><thead><tr><th>المستخدم</th><th>الدور</th><th>الحالة</th><th>التوثيق</th><th>آخر ظهور</th><th>الإجراءات</th></tr></thead><tbody id="usersTableBody"><tr><td colspan="6" class="loading"><div class="spinner"></div></td></tr></tbody></table></div>
                    </div>
                    <div class="card-footer"><div class="pagination" id="usersPagination"></div></div>
                </div>
            </section>

            <!-- Posts -->
            <section class="section" id="section-posts">
                <div class="page-header"><div class="page-title"><h1>المنشورات</h1><p>إدارة منشورات المستخدمين</p></div></div>
                <div class="card">
                    <div class="card-header"><h3><i class="fas fa-newspaper"></i> قائمة المنشورات</h3></div>
                    <div class="card-body">
                        <div class="table-container"><table class="table"><thead><tr><th>الكاتب</th><th>المحتوى</th><th>الإعجابات</th><th>التعليقات</th><th>التاريخ</th><th>الإجراءات</th></tr></thead><tbody id="postsTableBody"><tr><td colspan="6" class="loading"><div class="spinner"></div></td></tr></tbody></table></div>
                    </div>
                    <div class="card-footer"><div class="pagination" id="postsPagination"></div></div>
                </div>
            </section>

            <!-- Circles -->
            <section class="section" id="section-circles">
                <div class="page-header"><div class="page-title"><h1>الدوائر</h1><p>إدارة الدوائر والمجموعات</p></div></div>
                <div class="card">
                    <div class="card-header"><h3><i class="fas fa-circle-nodes"></i> قائمة الدوائر</h3></div>
                    <div class="card-body">
                        <div class="table-container"><table class="table"><thead><tr><th>اسم الدائرة</th><th>المنشئ</th><th>الأعضاء</th><th>النوع</th><th>التاريخ</th><th>الإجراءات</th></tr></thead><tbody id="circlesTableBody"><tr><td colspan="6" class="loading"><div class="spinner"></div></td></tr></tbody></table></div>
                    </div>
                    <div class="card-footer"><div class="pagination" id="circlesPagination"></div></div>
                </div>
            </section>

            <!-- Logs -->
            <section class="section" id="section-logs">
                <div class="page-header"><div class="page-title"><h1>سجل العمليات</h1><p>سجل نشاط المشرفين</p></div></div>
                <div class="card">
                    <div class="card-header"><h3><i class="fas fa-history"></i> سجل الأدمن</h3></div>
                    <div class="card-body">
                        <div class="table-container"><table class="table"><thead><tr><th>المشرف</th><th>الإجراء</th><th>التفاصيل</th><th>IP</th><th>التاريخ</th></tr></thead><tbody id="logsTableBody"><tr><td colspan="5" class="loading"><div class="spinner"></div></td></tr></tbody></table></div>
                    </div>
                    <div class="card-footer"><div class="pagination" id="logsPagination"></div></div>
                </div>
            </section>
        </main>
    </div>

    <!-- User Modal -->
    <div class="modal-overlay" id="userModal">
        <div class="modal">
            <div class="modal-header"><h3>تعديل المستخدم</h3><button class="modal-close" onclick="closeModal('userModal')">&times;</button></div>
            <div class="modal-body">
                <input type="hidden" id="editUserId">
                <div class="form-group"><label>اسم المستخدم</label><input type="text" id="editUsername" class="form-control"></div>
                <div class="form-group"><label>البريد الإلكتروني</label><input type="email" id="editEmail" class="form-control"></div>
                <div class="form-group"><label>الاسم الكامل</label><input type="text" id="editFullName" class="form-control"></div>
                <div class="form-group"><label>الدور</label><select id="editRole" class="form-control"><option value="user">مستخدم</option><option value="moderator">مشرف</option><option value="admin">أدمن</option></select></div>
                <div class="form-group"><label>الحالة</label><select id="editStatus" class="form-control"><option value="1">نشط</option><option value="0">غير نشط</option></select></div>
                <div class="form-group"><label>التوثيق</label><select id="editVerified" class="form-control"><option value="1">موثق</option><option value="0">غير موثق</option></select></div>
            </div>
            <div class="modal-footer"><button class="btn btn-secondary" onclick="closeModal('userModal')">إلغاء</button><button class="btn btn-primary" onclick="saveUser()">حفظ</button></div>
        </div>
    </div>

    <script>
        const CSRF_TOKEN = '<?php echo $csrfToken; ?>';
        let currentPage = { users: 1, posts: 1, circles: 1, logs: 1 };
        let userGrowthChart = null, roleChart = null;

        function showToast(message, type = 'success') {
            const container = document.getElementById('toastContainer');
            const toast = document.createElement('div');
            toast.className = `toast ${type}`;
            toast.innerHTML = `<i class="fas fa-${type === 'success' ? 'check-circle' : 'times-circle'}"></i> ${message}`;
            container.appendChild(toast);
            setTimeout(() => toast.remove(), 3000);
        }

        async function apiRequest(action, data = {}) {
            try {
                const formData = new FormData();
                formData.append('ajax_action', action);
                formData.append('csrf_token', CSRF_TOKEN);
                for (const [key, value] of Object.entries(data)) formData.append(key, value);
                const response = await fetch(window.location.href, { method: 'POST', body: formData });
                const result = await response.json();
                if (result.redirect) { window.location.reload(); return null; }
                return result;
            } catch (error) {
                showToast('حدث خطأ في الاتصال', 'error');
                return { success: false };
            }
        }

        function formatDate(dateStr) {
            if (!dateStr) return '-';
            return new Date(dateStr).toLocaleDateString('ar-EG');
        }

        function truncate(text, len = 50) { return text?.length > len ? text.substring(0, len) + '...' : text || '-'; }

        function getAvatar(avatar, name) { return avatar && avatar !== 'https://i.pravatar.cc/300' ? `<img src="${avatar}" alt="">` : (name?.charAt(0) || '?'); }

        async function logout() { if (confirm('تسجيل الخروج؟')) await apiRequest('logout'); window.location.reload(); }

        // Dashboard
        async function loadDashboard() {
            const result = await apiRequest('get_dashboard');
            if (result.success && result.data) {
                const d = result.data;
                document.getElementById('statsGrid').innerHTML = `
                    <div class="stat-card"><div class="stat-icon green"><i class="fas fa-users"></i></div><div class="stat-value">${d.total_users || 0}</div><div class="stat-label">إجمالي المستخدمين</div></div>
                    <div class="stat-card"><div class="stat-icon blue"><i class="fas fa-user-clock"></i></div><div class="stat-value">${d.active_users || 0}</div><div class="stat-label">نشطون (24 ساعة)</div></div>
                    <div class="stat-card"><div class="stat-icon orange"><i class="fas fa-user-plus"></i></div><div class="stat-value">${d.new_users_today || 0}</div><div class="stat-label">مستخدمون جدد اليوم</div></div>
                    <div class="stat-card"><div class="stat-icon red"><i class="fas fa-newspaper"></i></div><div class="stat-value">${d.total_posts || 0}</div><div class="stat-label">إجمالي المنشورات</div></div>
                    <div class="stat-card"><div class="stat-icon blue"><i class="fas fa-circle-nodes"></i></div><div class="stat-value">${d.total_circles || 0}</div><div class="stat-label">الدوائر</div></div>
                `;
                if (d.user_growth && d.user_growth.length) {
                    const ctx = document.getElementById('userGrowthChart').getContext('2d');
                    if (userGrowthChart) userGrowthChart.destroy();
                    userGrowthChart = new Chart(ctx, { type: 'line', data: { labels: d.user_growth.map(i => i.date), datasets: [{ label: 'مستخدمون جدد', data: d.user_growth.map(i => i.count), borderColor: '#00B248', backgroundColor: 'rgba(0,178,72,0.1)', fill: true, tension: 0.4 }] }, options: { responsive: true, maintainAspectRatio: false } });
                }
                if (d.role_distribution && d.role_distribution.length) {
                    const ctx = document.getElementById('roleChart').getContext('2d');
                    if (roleChart) roleChart.destroy();
                    roleChart = new Chart(ctx, { type: 'doughnut', data: { labels: d.role_distribution.map(r => r.role), datasets: [{ data: d.role_distribution.map(r => r.count), backgroundColor: ['#00B248', '#448AFF', '#FFB300', '#FF5252'] }] }, options: { responsive: true, maintainAspectRatio: false } });
                }
            }
        }

        // Users
        async function loadUsers(page = 1) {
            currentPage.users = page;
            const result = await apiRequest('get_users', { page, search: document.getElementById('userSearch')?.value || '', role: document.getElementById('userRoleFilter')?.value || '' });
            if (result.success) {
                const data = result.data;
                document.getElementById('usersTableBody').innerHTML = data.users.length ? data.users.map(u => `
                    <tr>
                        <td><div class="user-cell"><div class="avatar">${getAvatar(u.avatar, u.username)}</div><div><strong>${u.username}</strong><br><small>${u.email}</small></div></div></td>
                        <td><span class="badge badge-info">${u.role}</span></td>
                        <td>${u.is_active ? '<span class="badge badge-success">نشط</span>' : '<span class="badge badge-danger">غير نشط</span>'}</td>
                        <td>${u.is_verified ? '<span class="badge badge-success">موثق</span>' : '<span class="badge badge-warning">غير موثق</span>'}</td>
                        <td>${formatDate(u.last_seen)}</td>
                        <td><div class="actions"><button class="btn btn-sm btn-secondary" onclick="editUser(${u.id})"><i class="fas fa-edit"></i></button><button class="btn btn-sm btn-danger" onclick="deleteUser(${u.id})"><i class="fas fa-trash"></i></button></div></td>
                    </tr>
                `).join('') : '<tr><td colspan="6" class="empty-state"><i class="fas fa-users"></i><h3>لا يوجد مستخدمين</h3></td></tr>';
                const pag = document.getElementById('usersPagination');
                if (pag) pag.innerHTML = `<button onclick="loadUsers(${data.current_page-1})" ${data.current_page<=1?'disabled':''}>›</button><span>${data.current_page} / ${data.pages}</span><button onclick="loadUsers(${data.current_page+1})" ${data.current_page>=data.pages?'disabled':''}>‹</button>`;
            }
        }

        async function editUser(id) {
            const result = await apiRequest('get_user', { user_id: id });
            if (result.success && result.data) {
                const u = result.data;
                document.getElementById('editUserId').value = u.id;
                document.getElementById('editUsername').value = u.username;
                document.getElementById('editEmail').value = u.email;
                document.getElementById('editFullName').value = u.full_name || '';
                document.getElementById('editRole').value = u.role;
                document.getElementById('editStatus').value = u.is_active;
                document.getElementById('editVerified').value = u.is_verified;
                document.getElementById('userModal').classList.add('active');
            }
        }

        async function saveUser() {
            const result = await apiRequest('update_user', {
                user_id: document.getElementById('editUserId').value,
                username: document.getElementById('editUsername').value,
                email: document.getElementById('editEmail').value,
                full_name: document.getElementById('editFullName').value,
                role: document.getElementById('editRole').value,
                is_active: document.getElementById('editStatus').value,
                is_verified: document.getElementById('editVerified').value
            });
            if (result.success) { showToast('تم تحديث المستخدم'); closeModal('userModal'); loadUsers(currentPage.users); }
            else showToast(result.message, 'error');
        }

        async function deleteUser(id) {
            if (confirm('حذف المستخدم؟')) {
                const result = await apiRequest('delete_user', { user_id: id });
                if (result.success) { showToast('تم الحذف'); loadUsers(currentPage.users); }
                else showToast(result.message, 'error');
            }
        }

        // Posts
        async function loadPosts(page = 1) {
            currentPage.posts = page;
            const result = await apiRequest('get_posts', { page });
            if (result.success) {
                const data = result.data;
                document.getElementById('postsTableBody').innerHTML = data.posts.length ? data.posts.map(p => `
                    <tr>
                        <td><div class="user-cell"><div class="avatar">${getAvatar(p.avatar, p.username)}</div>${p.username || 'محذوف'}</div></td>
                        <td>${truncate(p.content, 60)}</td>
                        <td>${p.likes_count || 0}</td>
                        <td>${p.comments_count || 0}</td>
                        <td>${formatDate(p.created_at)}</td>
                        <td><button class="btn btn-sm btn-danger" onclick="deletePost(${p.id})"><i class="fas fa-trash"></i></button></td>
                    </tr>
                `).join('') : '<tr><td colspan="6" class="empty-state"><i class="fas fa-newspaper"></i><h3>لا يوجد منشورات</h3></td></tr>';
                const pag = document.getElementById('postsPagination');
                if (pag) pag.innerHTML = `<button onclick="loadPosts(${data.current_page-1})" ${data.current_page<=1?'disabled':''}>›</button><span>${data.current_page} / ${data.pages}</span><button onclick="loadPosts(${data.current_page+1})" ${data.current_page>=data.pages?'disabled':''}>‹</button>`;
            }
        }

        async function deletePost(id) {
            if (confirm('حذف المنشور؟')) {
                const result = await apiRequest('delete_post', { post_id: id });
                if (result.success) { showToast('تم الحذف'); loadPosts(currentPage.posts); }
                else showToast(result.message, 'error');
            }
        }

        // Circles
        async function loadCircles(page = 1) {
            currentPage.circles = page;
            const result = await apiRequest('get_circles', { page });
            if (result.success) {
                const data = result.data;
                document.getElementById('circlesTableBody').innerHTML = data.circles.length ? data.circles.map(c => `
                    <tr>
                        <td><strong>${c.name}</strong><br><small>${c.slug}</small></td>
                        <td>${c.creator_name || 'محذوف'}</td>
                        <td>${c.members_count || 0}</td>
                        <td><span class="badge ${c.is_private ? 'badge-warning' : 'badge-success'}">${c.is_private ? 'خاص' : 'عام'}</span></td>
                        <td>${formatDate(c.created_at)}</td>
                        <td><button class="btn btn-sm btn-danger" onclick="deleteCircle(${c.id})"><i class="fas fa-trash"></i></button></td>
                    </tr>
                `).join('') : '<tr><td colspan="6" class="empty-state"><i class="fas fa-circle-nodes"></i><h3>لا يوجد دوائر</h3></td></tr>';
                const pag = document.getElementById('circlesPagination');
                if (pag) pag.innerHTML = `<button onclick="loadCircles(${data.current_page-1})" ${data.current_page<=1?'disabled':''}>›</button><span>${data.current_page} / ${data.pages}</span><button onclick="loadCircles(${data.current_page+1})" ${data.current_page>=data.pages?'disabled':''}>‹</button>`;
            }
        }

        async function deleteCircle(id) {
            if (confirm('حذف الدائرة؟')) {
                const result = await apiRequest('delete_circle', { circle_id: id });
                if (result.success) { showToast('تم الحذف'); loadCircles(currentPage.circles); }
                else showToast(result.message, 'error');
            }
        }

        // Logs
        async function loadLogs(page = 1) {
            currentPage.logs = page;
            const result = await apiRequest('get_admin_logs', { page });
            if (result.success) {
                const data = result.data;
                document.getElementById('logsTableBody').innerHTML = data.logs.length ? data.logs.map(l => `
                    <tr><td>${l.username || 'نظام'}</td><td><span class="badge badge-info">${l.action}</span></td><td>${truncate(l.details, 40)}</td><td><code>${l.ip_address}</code></td><td>${formatDate(l.created_at)}</td></tr>
                `).join('') : '<tr><td colspan="5" class="empty-state"><i class="fas fa-history"></i><h3>لا يوجد سجلات</h3></td></tr>';
                const pag = document.getElementById('logsPagination');
                if (pag) pag.innerHTML = `<button onclick="loadLogs(${data.current_page-1})" ${data.current_page<=1?'disabled':''}>›</button><span>${data.current_page} / ${data.pages}</span><button onclick="loadLogs(${data.current_page+1})" ${data.current_page>=data.pages?'disabled':''}>‹</button>`;
            }
        }

        // Navigation
        function closeModal(id) { document.getElementById(id).classList.remove('active'); }
        document.querySelectorAll('.menu-item').forEach(item => {
            item.addEventListener('click', () => {
                const section = item.dataset.section;
                document.querySelectorAll('.menu-item').forEach(i => i.classList.remove('active'));
                item.classList.add('active');
                document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
                document.getElementById(`section-${section}`).classList.add('active');
                document.getElementById('sidebar')?.classList.remove('active');
                if (section === 'dashboard') loadDashboard();
                else if (section === 'users') loadUsers();
                else if (section === 'posts') loadPosts();
                else if (section === 'circles') loadCircles();
                else if (section === 'logs') loadLogs();
            });
        });
        document.getElementById('mobileMenuBtn')?.addEventListener('click', () => document.getElementById('sidebar').classList.toggle('active'));

        // Initial load
        loadDashboard();
        <?php if (isset($_SESSION['admin_id'])): ?>
        // تحميل البيانات الأولية
        <?php endif; ?>
    </script>
    <?php endif; ?>
</body>
</html>
