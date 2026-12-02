
from getpass import getpass
from database import create_user

print("\n===== CYBERSHIELD ADMIN SETUP =====")

name = input("Enter admin name: ").strip()
email = input("Enter admin email: ").strip()

password = getpass("Create admin password: ")
confirm_password = getpass("Confirm admin password: ")

if password != confirm_password:
    print("Passwords do not match!")
else:
    success, message = create_user(
        name,
        email,
        password,
        "Admin"
    )

    print(message)
