# Thiết kế Kiến trúc: Hệ thống Ủy quyền và Thu hồi Phiên (HR Portal)

Tài liệu này trình bày chi tiết về thiết kế luồng dữ liệu (Sequence Diagram), chiến lược quản lý trạng thái "Revoke" và cách xử lý các kịch bản ngoại lệ bảo mật của HR Portal.

---

## 1. Sơ đồ luồng dữ liệu (Sequence Diagrams)

### Luồng 1: Đăng nhập cấp cặp Token
Khi nhân viên đăng nhập thành công bằng tài khoản và mật khẩu, hệ thống sẽ cấp một cặp Access Token (ngắn hạn) và Refresh Token (dài hạn).

```mermaid
sequenceDiagram
    autonumber
    actor Employee as Nhân viên / Admin
    participant Client as Web/Mobile Client
    participant AuthCtrl as AuthController
    participant AuthSer as AuthService
    participant TokenProv as JwtTokenProvider
    participant DB as H2 Database

    Employee->>Client: Nhập tài khoản & mật khẩu
    Client->>AuthCtrl: POST /api/auth/login
    AuthCtrl->>AuthSer: authenticate(username, password)
    AuthSer->>DB: Truy vấn user & kiểm tra mật khẩu
    DB-->>AuthSer: User hoạt động (active = true)
    AuthSer->>TokenProv: generateAccessToken(user)
    TokenProv-->>AuthSer: Access Token (15 phút)
    AuthSer->>TokenProv: generateRefreshToken(user)
    TokenProv-->>AuthSer: Refresh Token (UUID)
    AuthSer->>DB: Lưu Refresh Token vào DB (revoked = false)
    AuthSer-->>AuthCtrl: Trả về cặp Token
    AuthCtrl-->>Client: 200 OK (JWT Payload)
```

### Luồng 2: Dùng Refresh Token đổi Access Token mới
Khi Access Token hết hạn, Client gửi Refresh Token lên để nhận Access Token mới mà không yêu cầu người dùng đăng nhập lại.

```mermaid
sequenceDiagram
    autonumber
    participant Client as Web/Mobile Client
    participant AuthCtrl as AuthController
    participant AuthSer as AuthService
    participant DB as H2 Database
    participant TokenProv as JwtTokenProvider

    Client->>AuthCtrl: POST /api/auth/refresh (gửi Refresh Token)
    AuthCtrl->>AuthSer: refreshAccessToken(refreshTokenStr)
    AuthSer->>DB: Tìm Refresh Token trong DB
    alt Không tìm thấy Token
        DB-->>AuthSer: Null
        AuthSer-->>AuthCtrl: Ném lỗi TokenNotFound
        AuthCtrl-->>Client: 401 Unauthorized (Token không tồn tại)
    else Tìm thấy Token
        DB-->>AuthSer: Bản ghi Refresh Token
        AuthSer->>AuthSer: Kiểm tra thời hạn (expiryDate < now)
        alt Token hết hạn
            AuthSer->>DB: Xóa token khỏi DB
            AuthSer-->>AuthCtrl: Ném lỗi TokenExpired
            AuthCtrl-->>Client: 401 Unauthorized (Refresh token hết hạn)
        else Token còn hạn
            AuthSer->>AuthSer: Kiểm tra cờ revoked == true
            alt Token bị thu hồi (Blacklisted)
                AuthSer-->>AuthCtrl: Ném lỗi TokenRevoked
                AuthCtrl-->>Client: 403 Forbidden (Token đã bị thu hồi)
            else Token hợp lệ
                AuthSer->>TokenProv: generateAccessToken(user)
                TokenProv-->>AuthSer: Access Token mới
                AuthSer-->>AuthCtrl: Access Token mới
                AuthCtrl-->>Client: 200 OK (Access Token mới)
            end
        end
    end
```

### Luồng 3: Tiến trình Revoke Token (Nút bấm hoảng loạn)
Khi nhân viên nghỉ việc hoặc có sự cố bảo mật, Quản trị viên (Admin) hoặc chính nhân viên thực hiện thu hồi (Revoke) phiên làm việc để vô hiệu hóa hoàn toàn Refresh Token lập tức.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Admin / Nhân viên
    participant Client as Web/Mobile Client
    participant AuthCtrl as AuthController
    participant AuthSer as AuthService
    participant DB as H2 Database

    Admin->>Client: Bấm nút Đăng xuất / Thu hồi
    Client->>AuthCtrl: POST /api/auth/revoke (gửi Refresh Token)
    AuthCtrl->>AuthSer: revokeToken(refreshTokenStr)
    AuthSer->>DB: Tìm Refresh Token tương ứng
    DB-->>AuthSer: Bản ghi Refresh Token
    AuthSer->>DB: Cập nhật cờ revoked = true
    AuthSer-->>AuthCtrl: Thành công
    AuthCtrl-->>Client: 200 OK (Đã thu hồi thành công)
```

---

## 2. Chiến lược lưu trữ trạng thái "Revoke" và Kiểm tra tối ưu

Để kiểm tra trạng thái thu hồi của token một cách nhanh nhất mà không gây quá tải cho hệ thống dữ liệu chính:

1. **Lưu trữ vật lý (Persistence):**
   - Trạng thái thu hồi được lưu trữ trong bảng `refresh_tokens` trong Database SQL (trong bài này là H2) dưới dạng cột boolean `revoked` (mặc định `false`, chuyển thành `true` khi bị thu hồi).
2. **Chiến lược kiểm tra nhanh nhất trong Thực tế (Production):**
   - **Ứng dụng Redis Cache:** Lưu trữ danh sách đen (Blacklist) các Refresh Token đã bị thu hồi vào Redis với thời gian hết hạn (TTL) bằng chính thời gian sống còn lại của token đó.
   - **Luồng xác thực:** Khi kiểm tra xác thực, hệ thống thực hiện kiểm tra trong Redis trước ($O(1)$ lookup time). Nếu tìm thấy khóa trong Redis, từ chối yêu cầu ngay lập tức mà không cần kết nối tới Cơ sở dữ liệu quan hệ (SQL Database), giảm thiểu độ trễ phản hồi xuống dưới 1-2 ms.
3. **Cơ chế tức thì khi tài khoản bị vô hiệu hóa:**
   - Khi Access Token của một nhân viên bị sa thải vẫn còn hạn (dưới 15 phút), để ngăn chặn họ gọi API, `JwtAuthenticationFilter` sẽ trích xuất `username` từ Access Token và truy vấn nhanh trạng thái hoạt động của User (`user.isActive()`). Nếu trạng thái là `false`, phiên truy cập bị từ chối ngay lập tức mà không cần đợi Access Token hết hạn.

---

## 3. Quản lý Bẫy dữ liệu (Edge Cases)

Hệ thống xử lý lỗi tập trung thông qua `JwtAuthenticationEntryPoint` để trả về các mã HTTP và thông báo cụ thể cho client:

| Kịch bản lỗi | Mã lỗi HTTP | Nội dung JSON phản hồi |
| :--- | :--- | :--- |
| **Kịch bản 1:** Dùng Access Token hết hạn | `401 Unauthorized` | `{"error": "Access Token has expired", "status": 401}` |
| **Kịch bản 2:** Dùng Refresh Token đã bị Revoke | `403 Forbidden` | `{"error": "Refresh Token has been revoked", "status": 403}` |
| **Kịch bản 3:** Token sai định dạng / sai chữ ký | `401 Unauthorized` | `{"error": "Invalid or tampered token", "status": 401}` |
