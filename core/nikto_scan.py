import subprocess

def run_nikto(target):

    print("\nStarting Nikto Web Scan...\n")

    nikto_path = r"C:\Users\ajayy\Downloads\nikto-main\nikto-main\program\nikto.pl"

    try:
        result = subprocess.run(
            ["perl", nikto_path, "-h", target],
            capture_output=True,
            text=True
        )

        print(result.stdout)

    except Exception as e:
        print("Nikto scan failed:", e)