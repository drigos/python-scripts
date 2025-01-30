import argparse
import csv
import os
from collections import defaultdict
from tabulate import tabulate

parser = argparse.ArgumentParser(description='Calculate coverage of WAF resources.')
parser.add_argument('--input-file', default='workspace/waf-coverage.csv', help='Input CSV file. Default is waf-coverage.csv.')
parser.add_argument('--debug', action='store_true', help='Print debug table.')

args = parser.parse_args()

input_csv_filepath = os.path.expanduser(args.input_file)
input_file_path, input_file_extension = os.path.splitext(args.input_file)
elb_csv_filepath = os.path.expanduser(f'{input_file_path}-for-elb{input_file_extension}')
cloudfront_csv_filepath = os.path.expanduser(f'{input_file_path}-for-cloudfront{input_file_extension}')
apigw_csv_filepath = os.path.expanduser(f'{input_file_path}-for-apigw{input_file_extension}')


def calculate_waf_coverage(resources):
    coverage_results = {}

    for profile_prefix in resources['total_count']:
        total_count = resources['total_count'][profile_prefix]
        waf_count = resources['waf_count'].get(profile_prefix, 0)

        percentage = (waf_count / total_count) * 100
        coverage_results[profile_prefix] = f"{percentage:.2f}%"

    return coverage_results


def count_cloudfront_with_waf(csv_file_path):
    total_count = defaultdict(int)
    waf_count = defaultdict(int)
    all_resources = []
    waf_resources = []

    with open(csv_file_path, mode='r', encoding='utf-8') as file:
        reader = csv.DictReader(file)

        for row in reader:
            total_count[row['profile_prefix']] += 1
            all_resources.append(row)

            # This rule is explicit to serve as documentation, but it is the same as row['waf_version'] == 'v2'
            if row['waf_version'].lower() == 'v1' or row['associated_waf'].lower() == 'none':
                continue

            waf_count[row['profile_prefix']] += 1
            waf_resources.append(row)

    return {
        'counts': { 'total_count': total_count, 'waf_count': waf_count },
        'resources': { 'all_resources': all_resources, 'waf_resources': waf_resources }
    }


def count_elb_with_waf(csv_file_path):
    total_count = defaultdict(int)
    waf_count = defaultdict(int)
    all_resources = []
    waf_resources = []

    with open(csv_file_path, mode='r', encoding='utf-8') as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row['marked_as_waf_ignore'].lower() == 'true' or row['scheme'].lower() == 'internal' or row['type'].lower() == 'network':
                continue

            total_count[row['profile_prefix']] += 1
            all_resources.append(row)

            # This rule is explicit to serve as documentation, but it is the same as row['waf_version'] == 'v2'
            if row['type'].lower() == 'classic' or row['waf_version'].lower() == 'v1' or row['associated_waf'].lower() == 'none':
                continue

            waf_count[row['profile_prefix']] += 1
            waf_resources.append(row)

    return {
        'counts': { 'total_count': total_count, 'waf_count': waf_count },
        'resources': { 'all_resources': all_resources, 'waf_resources': waf_resources }
    }


def count_apigw_with_waf(csv_file_path):
    total_count = defaultdict(int)
    waf_count = defaultdict(int)
    all_resources = []
    waf_resources = []

    with open(csv_file_path, mode='r', encoding='utf-8') as file:
        reader = csv.DictReader(file)

        for row in reader:
            if row['endpoint_type'].lower() == 'private':
                continue

            total_count[row['profile_prefix']] += 1
            all_resources.append(row)

            # This rule is explicit to serve as documentation, but it is the same as row['waf_version'] == 'v2'
            if row['protocol'].lower() == 'http' or row['waf_version'].lower() == 'v1' or row['associated_waf'].lower() == 'none':
                continue

            waf_count[row['profile_prefix']] += 1
            waf_resources.append(row)

    return {
        'counts': { 'total_count': total_count, 'waf_count': waf_count },
        'resources': { 'all_resources': all_resources, 'waf_resources': waf_resources }
    }


def generate_profile_prefixes(*resources):
    profile_prefixes = set()
    for resource in resources:
        profile_prefixes |= set(resource['total_count'].keys())
    
    return profile_prefixes


def summarize_waf_info(cloudfront_resources, elb_resources, apigw_resources):
    combined_resources = {
        'total_count': defaultdict(int),
        'waf_count': defaultdict(int),
    }
    profile_prefixes = generate_profile_prefixes(cloudfront_resources, elb_resources, apigw_resources)
    
    for profile_prefix in profile_prefixes:
        combined_resources['total_count'][profile_prefix] = \
            cloudfront_resources['total_count'].get(profile_prefix, 0) + \
            elb_resources['total_count'].get(profile_prefix, 0) + \
            apigw_resources['total_count'].get(profile_prefix, 0)

        combined_resources['waf_count'][profile_prefix] = \
            cloudfront_resources['waf_count'].get(profile_prefix, 0) + \
            elb_resources['waf_count'].get(profile_prefix, 0) + \
            apigw_resources['waf_count'].get(profile_prefix, 0)
    
    return combined_resources


def print_debug_table(summarized_resources, cloudfront_resources, elb_resources, apigw_resources):
    combined_resources = {}
    profile_prefixes = summarized_resources['total_count'].keys()
    for profile_prefix in profile_prefixes:
        combined_resources[profile_prefix] = {
        'CloudFront: All': cloudfront_resources['total_count'].get(profile_prefix, 0),
        'CloudFront: WAF': cloudfront_resources['waf_count'].get(profile_prefix, 0),
        'ELB: All': elb_resources['total_count'].get(profile_prefix, 0),
        'ELB: WAF': elb_resources['waf_count'].get(profile_prefix, 0),
        'API Gateway: All': apigw_resources['total_count'].get(profile_prefix, 0),
        'API Gateway: WAF': apigw_resources['waf_count'].get(profile_prefix, 0),
        'Summarized: All': summarized_resources['total_count'].get(profile_prefix, 0),
        'Summarized: WAF': summarized_resources['waf_count'].get(profile_prefix, 0),
    }

    headers = [
        'Profile Prefix',
        'CloudFront: All',
        'CloudFront: WAF',
        'ELB: All',
        'ELB: WAF',
        'API Gateway: All',
        'API Gateway: WAF',
        'Summarized: All',
        'Summarized: WAF'
    ]
    table_data = [[profile_prefix] + list(stats.values()) for profile_prefix, stats in combined_resources.items()]

    print()
    print(tabulate(table_data, headers=headers, tablefmt='grid'))
    print()


def print_coverage_table(summarized_resources, cloudfront_coverage, elb_coverage, apigw_coverage):
    combined_resources = {}
    profile_prefixes = summarized_resources['total_count'].keys()
    for profile_prefix in profile_prefixes:
        combined_resources[profile_prefix] = {
        'CloudFront': cloudfront_coverage.get(profile_prefix, 'N/A'),
        'ELB': elb_coverage.get(profile_prefix, 'N/A'),
        'API Gateway': apigw_coverage.get(profile_prefix, 'N/A'),
        'Summarized': summarized_coverage.get(profile_prefix, 'N/A'),
    }

    headers = ['Profile Prefix', 'CloudFront', 'ELB', 'API Gateway', 'Summarized']
    table_data = [ [profile_prefix] + list(stats.values()) for profile_prefix, stats in combined_resources.items()]

    print(tabulate(table_data, headers=headers, tablefmt='grid'))


if __name__ == '__main__':
    cloudfront = count_cloudfront_with_waf(cloudfront_csv_filepath)
    elb = count_elb_with_waf(elb_csv_filepath)
    apigw = count_apigw_with_waf(apigw_csv_filepath)

    summarized_resources = summarize_waf_info(cloudfront['counts'], elb['counts'], apigw['counts'])

    if args.debug:
        print_debug_table(summarized_resources, cloudfront['counts'], elb['counts'], apigw['counts'])

    cloudfront_coverage = calculate_waf_coverage(cloudfront['counts'])
    elb_coverage = calculate_waf_coverage(elb['counts'])
    apigw_coverage = calculate_waf_coverage(apigw['counts'])
    summarized_coverage = calculate_waf_coverage(summarized_resources)

    print_coverage_table(summarized_resources, cloudfront_coverage, elb_coverage, apigw_coverage)
