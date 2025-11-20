import boto3
from botocore.exceptions import ClientError

def check_s3_public_access():
    """Checks all S3 buckets in the configured region for public access."""
    print("--- S3 Bucket Public Access Audit ---")

    # Initialize the S3 client
    # The Boto3 client automatically uses the credentials set by 'aws configure'
    s3_client = boto3.client('s3')

    # Get a list of all bucket names
    try:
        response = s3_client.list_buckets()
        buckets = [b['Name'] for b in response.get('Buckets', [])]
    except ClientError as e:
        print(f"Error listing buckets: {e}")
        return

    vulnerable_buckets = []

    for bucket_name in buckets:
        is_public = False

        # 1. Check for Public Read ACL
        try:
            # We check the Grantee with URI for 'http://acs.amazonaws.com/groups/global/AllUsers'
            acl_response = s3_client.get_bucket_acl(Bucket=bucket_name)
            for grant in acl_response['Grants']:
                if 'URI' in grant['Grantee'] and 'AllUsers' in grant['Grantee']['URI']:
                    is_public = True
                    break
        except ClientError:
            # Skip if we don't have permissions or bucket is configured differently
            pass

        if is_public:
            vulnerable_buckets.append(bucket_name)

    if vulnerable_buckets:
        print(f"⚠️ FOUND {len(vulnerable_buckets)} VULNERABLE BUCKETS:")
        for bucket in vulnerable_buckets:
            print(f"   - {bucket} (Public ACL found)")
    else:
        print("✅ SUCCESS: No publicly accessible buckets found via ACL.")

    print("-" * 35)

def check_iam_mfa_status():
    """Checks all IAM users for active Multi-Factor Authentication (MFA)."""
    print("--- IAM MFA Compliance Audit ---")

    # Initialize the IAM client
    iam_client = boto3.client('iam')

    # Get all IAM users
    users = []
    # Use a paginator to handle accounts with many users
    paginator = iam_client.get_paginator('list_users')
    for response in paginator.paginate():
        users.extend(response.get('Users', []))

    non_mfa_users = []

    for user in users:
        user_name = user['UserName']

        # List all MFA devices for the user
        mfa_response = iam_client.list_mfa_devices(UserName=user_name)

        if not mfa_response['MFADevices']:
            non_mfa_users.append(user_name)

    if non_mfa_users:
        print(f"⚠️ FOUND {len(non_mfa_users)} NON-COMPLIANT USERS (No MFA):")
        for user in non_mfa_users:
            print(f"   - {user}")
    else:
        print("✅ SUCCESS: All IAM users have MFA enabled (Compliant).")

    print("-" * 35)


if __name__ == "__main__":
    check_s3_public_access()
    check_iam_mfa_status()