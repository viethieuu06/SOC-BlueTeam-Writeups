# JetBrains — CyberDefenders Writeup

- **Category:** Network Forensics
- **Tool:** Wireshark
- **Status:** Completed

## Scenario

Kẻ tấn công khai thác máy chủ JetBrains TeamCity, upload
webshell và thực hiện các hoạt động trên hệ thống.
Bài lab cung cấp PCAP để điều tra quá trình tấn công.

## Q1. Identifying the attacker's IP address helps trace the source and stop further attacks. What is the attacker's IP address?
### Cách tìm

- Bộ lọc sử dụng: http.request.method == "POST"
- Request đáng ngờ:/hax?jsp=/app/rest/users;.jsp, POST /admin/pluginUpload.html, POST /plugins/NSt8bHTg/NSt8bHTg.jsp, POST /loginSubmit.html
- Lý do xác định đây là IP kẻ tấn công:Đây là IP duy nhất thực hiện chuỗi hành vi bất thường liên tục: bypass xác thực -> tạo user admin -> upload plugin -> thực thi lệnh qua webshell.

### Bằng chứng

<img width="3114" height="1385" alt="ảnh" src="https://github.com/user-attachments/assets/32577f80-0b60-4b5d-a4b3-5f3b99882d31" />


### Đáp án

`23.158.56.196`

## Q2. To identify potential vulnerability exploitation, what version of our web server service is running?

### Cách tìm

- Request dùng để lấy thông tin máy chủ: Xác định vị trí các yêu cầu HTTP GET từ kẻ tấn công tới các đường dẫn như sau: /hax?jsp=/app/rest/server;.jsp
- Cách chuyển tới response: Chuột phải vào response -> Follow -> HTTP Stream (hoặc xem khung HTTP response). -> find: Server version
- Trường chứa phiên bản: Server version == 2023.11.3

### Bằng chứng

<img width="3113" height="1642" alt="ảnh" src="https://github.com/user-attachments/assets/bc25553d-e3ce-41de-8a58-99f6c625d2a8" />


### Đáp án

`2023.11.3`

## Q3. After identifying the version of our web server service, what CVE number corresponds to the vulnerability the attacker exploited?

### Cách xác định

- Phiên bản bị ảnh hưởng: TeamCity 2013.11.3
- Đường dẫn hoặc hành vi khai thác quan sát được: Request POST /hax?jsp=/app/rest/users;.jsp (kỹ thuật path traversal kết hợp bypass xác thực).
- Đối chiếu với tài liệu bảo mật: Lỗ hổng Authentication Bypass ảnh hưởng đến các phiên bản TeamCity trước 2023.11.4.

### Tài liệu tham khảo

[Thêm link thông báo bảo mật hoặc phân tích kỹ thuật.](https://nvd.nist.gov/vuln/detail/CVE-2024-27198)

### Đáp án

`CVE-2024-27198`

## Q4. What username and password did the attacker use to successfully authenticate to the TeamCity server using HTTP Basic Authentication?

### Cách tìm

- Bộ lọc sử dụng: Identify the POST request to /hax?jsp=/app/rest/users;.jsp
- Vị trí thông tin HTTP Basic Authentication: Trong request tạo user mới, xem phần body (thường ở định dạng JSON) chứa thông tin username và password.
- Phản hồi chứng minh xác thực thành công: HTTP Status 200 OK và trả về thông tin user vừa tạo với role SYSTEM_ADMIN.

### Bằng chứng

<img width="3109" height="1635" alt="ảnh" src="https://github.com/user-attachments/assets/1283ced6-7cec-4d22-93b2-2dea519a936a" />


### Đáp án

`c9loyemw:CL5vzdwLuK`

## Q5. The attacker uploaded a webshell to ensure his access to the system. What is the name of the file that the attacker uploaded?

### Cách tìm

- Request upload: POST /admin/pluginUpload.html
- Vị trí trường filename: Trong header Content-Disposition của phần multipart/form-data.
- Tên file quan sát được: Tệp ZIP chứa mã độc JSP bên trong.

### Bằng chứng

<img width="3113" height="1644" alt="ảnh" src="https://github.com/user-attachments/assets/e88abb76-d70f-435b-8c54-afb844ccf974" />


### Đáp án

`NSt8bHTg.zip`

## Q6. When did the attacker execute their first command via the web shell?

### Cách tìm

- Đường dẫn webshell: /plugins/NSt8bHTg/NSt8bHTg.jsp
- Bộ lọc sử dụng: ip.src == 23.158.56.196 && http.request.uri contains "NSt8bHTg.jsp"
- Request đầu tiên chứa lệnh: Gói tin POST chứa body cmd=ls.
- Lệnh được gửi: ls
- Thời gian và múi giờ: Xem cột Time hoặc trường Date trong HTTP Header (GMT/UTC).

### Bằng chứng

<img width="1790" height="1073" alt="ảnh" src="https://github.com/user-attachments/assets/260acb9b-6f56-42f4-90b0-9f3fa1b0f077" />


### Đáp án

`2024-06-30 08:03`

## Q7. The attacker tampered with a text file that contained the credentials of the admin user of the webserver. What new username and password did the attacker write in the file?

### Cách tìm

- Tìm các lệnh tương tác với file: Sử dụng Follow TCP Stream trên các request gửi đến webshell.
- Phân biệt lệnh đọc file với lệnh ghi đè: Tìm lệnh có chứa echo và dấu >.
- Đọc nội dung mới trong lệnh ghi file: echo "username:a1l4m,password:youarecompromised" > /tmp/Creds.txt

### Bằng chứng

<img width="3112" height="1635" alt="ảnh" src="https://github.com/user-attachments/assets/652efc07-cc08-4afa-8486-c38cfce597fb" 
<img width="3114" height="1638" alt="ảnh" src="https://github.com/user-attachments/assets/bc5a1fa4-7716-408a-b14b-993996b95c7e" />



### Đáp án

`a1l4m:youarecompromised`

## Q8. showed the attacker writing false credentials into Creds.txt. Which MITRE ATT&CK sub-technique (Data Manipulation family) describes that specific file-write action?

### Cách xác định

- Hành vi quan sát được: Ghi đè thông tin xác thực giả vào file Creds.txt.
- Loại dữ liệu bị tác động: Dữ liệu tĩnh được lưu trữ (Stored Data).
- Đối chiếu mô tả của MITRE ATT&CK: Thuộc chiến thuật Impact (T1565), cụ thể là kỹ thuật thao túng dữ liệu lưu trữ.

### Tài liệu tham khảo

[Thêm link trang MITRE tương ứng.](https://attack.mitre.org/techniques/T1565/001/)

### Đáp án

`T1565.001`

## Q9. Immediately after gaining a shell, the attacker executed a docker command that mounted the host filesystem and chrooted into it — providing full host access. What was that exact command? (Do NOT include the cmd= prefix seen in the HTTP body.)

### Cách tìm

- Tìm các lệnh liên quan đến Docker trong request webshell: ip.src == 23.158.56.196 && http contains "docker" && http.request.method == "POST"
- Đọc đầy đủ giá trị cmd.
- Giải thích các tùy chọn và đường dẫn trong lệnh: -v /:/mnt (mount thư mục gốc của host vào /mnt của container), --rm (xóa container sau khi chạy), -it alpine (sử dụng image alpine tương tác), chroot /mnt sh (thay đổi root thành thư mục /mnt và mở shell).

### Bằng chứng

<img width="3111" height="1637" alt="ảnh" src="https://github.com/user-attachments/assets/f3cf01da-4a6c-4072-b28d-d0345bf697eb" />


### Đáp án

`docker run --rm -it -v /:/host ubuntu chroot /host`

## Lessons Learned

- Những thao tác Wireshark mình đã học.
- Những chỗ mình nhầm và cách kiểm tra lại.
- Những kiến thức cần tìm hiểu thêm.

## References

- https://cyberdefenders.org/blueteam-ctf-challenges/jetbrains/
- Các tài liệu và walkthrough đã tham khảo.
